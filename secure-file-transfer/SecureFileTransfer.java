package securefiletransfer;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

public class SecureFileTransfer {
    // GUI组件定义
    private JFrame frame;
    private JTextArea logTextArea;
    private JTextField encryptInputField, encryptOutputField, rsaPubKeyField, rsaPriKeyField;
    private JTextField decryptInputField, decryptOutputField;
    // 固定默认文件夹路径（项目根目录下的"SecureFileData"）
    private static final String DEFAULT_FOLDER = "SecureFileData";
    // 日志文件路径（默认文件夹下）
    private static final String LOG_FILE_PATH = DEFAULT_FOLDER + File.separator + "transfer_log.txt";

    // -------------------------- 核心功能方法（路径逻辑优化：支持默认/自定义） --------------------------
    public static KeyPair generateRSAKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        return keyGen.generateKeyPair();
    }

    public static byte[] rsaEncrypt(byte[] data, PublicKey publicKey) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, publicKey);
        return cipher.doFinal(data);
    }

    public static byte[] rsaDecrypt(byte[] data, PrivateKey privateKey) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.DECRYPT_MODE, privateKey);
        return cipher.doFinal(data);
    }

    public static String calculateFileMD5(String filePath) throws Exception {
        MD5Tool md5Tool = new MD5Tool();
        try (InputStream fis = new FileInputStream(filePath)) {
            return md5Tool.calculateMD5(fis);
        }
    }

    // 加密文件：支持自定义完整路径，无则用默认文件夹+文件名
    public static void encryptFile(String inputFile, String outputFile, PublicKey rsaPublicKey) throws Exception {
        // 若输出路径仅为文件名（无路径分隔符），自动拼接默认文件夹
        if (!outputFile.contains(File.separator)) {
            createDefaultFolder();
            outputFile = DEFAULT_FOLDER + File.separator + outputFile;
        }
        // 若输出路径含自定义文件夹，确保父文件夹存在
        else {
            File parentDir = new File(outputFile).getParentFile();
            if (!parentDir.exists() && !parentDir.mkdirs()) {
                throw new IOException("无法创建自定义输出文件夹：" + parentDir.getAbsolutePath());
            }
        }

        // 生成DES密钥与IV
        KeyGenerator desKeyGen = KeyGenerator.getInstance("DES");
        desKeyGen.init(56);
        SecretKey desSecretKey = desKeyGen.generateKey();
        byte[] desKeyBytes = desSecretKey.getEncoded();

        byte[] ivBytes = new byte[8];
        new SecureRandom().nextBytes(ivBytes);

        // 读取原始文件与加密
        byte[] fileData = Files.readAllBytes(Paths.get(inputFile));
        log("原始文件大小: " + fileData.length + " 字节");
        byte[] paddedFileData = DESn.addPKCS5Padding(fileData, 8);
        byte[] encryptedFileData = DESn.cbcEncrypt(paddedFileData, desKeyBytes, ivBytes);

        // RSA加密DES密钥+IV
        byte[] desKeyAndIV = new byte[desKeyBytes.length + ivBytes.length];
        System.arraycopy(desKeyBytes, 0, desKeyAndIV, 0, desKeyBytes.length);
        System.arraycopy(ivBytes, 0, desKeyAndIV, desKeyBytes.length, ivBytes.length);
        byte[] encryptedDesKeyAndIV = rsaEncrypt(desKeyAndIV, rsaPublicKey);

        // 计算MD5与写入文件（UTF-8避免乱码）
        String fileMD5 = calculateFileMD5(inputFile);
        log("原始文件MD5: " + fileMD5);
        try (DataOutputStream dos = new DataOutputStream(new FileOutputStream(outputFile))) {
            dos.writeInt(encryptedDesKeyAndIV.length);
            dos.write(encryptedDesKeyAndIV);
            dos.write(fileMD5.getBytes(StandardCharsets.UTF_8));
            dos.write(encryptedFileData);
        }
        log("文件加密完成！输出文件：" + outputFile);
    }

    // 解密文件：支持自定义完整路径，无则用默认文件夹+文件名
    public static void decryptFile(String inputFile, String outputFile, PrivateKey rsaPrivateKey) throws Exception {
        // 若输出路径仅为文件名（无路径分隔符），自动拼接默认文件夹
        if (!outputFile.contains(File.separator)) {
            createDefaultFolder();
            outputFile = DEFAULT_FOLDER + File.separator + outputFile;
        }
        // 若输出路径含自定义文件夹，确保父文件夹存在
        else {
            File parentDir = new File(outputFile).getParentFile();
            if (!parentDir.exists() && !parentDir.mkdirs()) {
                throw new IOException("无法创建自定义输出文件夹：" + parentDir.getAbsolutePath());
            }
        }

        try (DataInputStream dis = new DataInputStream(new FileInputStream(inputFile))) {
            // 读取并解密DES密钥+IV
            int encryptedKeyIVLen = dis.readInt();
            byte[] encryptedDesKeyAndIV = new byte[encryptedKeyIVLen];
            dis.readFully(encryptedDesKeyAndIV);
            byte[] desKeyAndIV = rsaDecrypt(encryptedDesKeyAndIV, rsaPrivateKey);
            byte[] desKeyBytes = new byte[8];
            byte[] ivBytes = new byte[8];
            System.arraycopy(desKeyAndIV, 0, desKeyBytes, 0, 8);
            System.arraycopy(desKeyAndIV, 8, ivBytes, 0, 8);

            // 读取MD5并验证
            byte[] md5Bytes = new byte[32];
            dis.readFully(md5Bytes);
            String originalMD5 = new String(md5Bytes, StandardCharsets.UTF_8);
            log("原始文件MD5: " + originalMD5);

            // 读取加密内容并解密
            long totalFileLength = new File(inputFile).length();
            long readBytes = 4 + encryptedKeyIVLen + 32;
            int remainingBytes = (int) (totalFileLength - readBytes);
            byte[] encryptedFileData = new byte[remainingBytes];
            dis.readFully(encryptedFileData);
            log("加密文件内容大小: " + encryptedFileData.length + " 字节");

            byte[] decryptedPaddedData = DESn.cbcDecrypt(encryptedFileData, desKeyBytes, ivBytes);
            byte[] decryptedFileData = DESn.removePKCS5Padding(decryptedPaddedData);

            // MD5校验与写入文件
            MD5Tool md5Tool = new MD5Tool();
            String decryptedMD5 = md5Tool.calculateMD5(decryptedFileData);
            log("解密后文件MD5: " + decryptedMD5);
            if (!originalMD5.equals(decryptedMD5)) {
                throw new SecurityException("文件完整性验证失败！文件可能被篡改。");
            }

            Files.write(Paths.get(outputFile), decryptedFileData);
            log("文件解密完成！输出文件：" + outputFile);
            log("解密后文件大小: " + decryptedFileData.length + " 字节");
        }
    }

    // 保存RSA密钥到默认文件夹
    public static void saveRSAKey(String fileName, Key key) throws Exception {
        createDefaultFolder();
        String filePath = DEFAULT_FOLDER + File.separator + fileName;
        Files.write(Paths.get(filePath), key.getEncoded());
        log("RSA密钥已保存到: " + filePath);
    }

    // 加载RSA公钥（支持任意路径）
    public static PublicKey loadRSAPublicKey(String filePath) throws Exception {
        if (!new File(filePath).exists()) {
            throw new FileNotFoundException("公钥文件不存在：" + filePath);
        }
        byte[] keyBytes = Files.readAllBytes(Paths.get(filePath));
        X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return keyFactory.generatePublic(spec);
    }

    // 加载RSA私钥（支持任意路径）
    public static PrivateKey loadRSAPrivateKey(String filePath) throws Exception {
        if (!new File(filePath).exists()) {
            throw new FileNotFoundException("私钥文件不存在：" + filePath);
        }
        byte[] keyBytes = Files.readAllBytes(Paths.get(filePath));
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return keyFactory.generatePrivate(spec);
    }

    // 创建默认文件夹（不存在则创建）
    public static void createDefaultFolder() {
        File folder = new File(DEFAULT_FOLDER);
        if (!folder.exists()) {
            if (folder.mkdirs()) {
                log("默认文件夹创建成功：" + folder.getAbsolutePath());
            } else {
                log("默认文件夹创建失败：" + folder.getAbsolutePath());
            }
        }
    }

    // -------------------------- GUI日志与全局变量 --------------------------
    private static JTextArea globalLogArea;

    // 日志输出（UTF-8编码，同步GUI+文件，解决中文乱码）
    private static void log(String msg) {
        System.out.println(msg);

        // GUI日志区（中文字体）
        if (globalLogArea != null) {
            SwingUtilities.invokeLater(() -> {
                globalLogArea.append(msg + "\n");
                globalLogArea.setCaretPosition(globalLogArea.getText().length());
            });
        }

        // 日志写入文件（FileWriter 默认用平台编码，显式指定 UTF-8）
        try {
            File logDir = new File(LOG_FILE_PATH).getParentFile();
            if (logDir != null && !logDir.exists()) {
                logDir.mkdirs();
            }
        } catch (SecurityException ignored) {
            // 目录创建失败时由下方写入失败分支统一提示
        }
        try (BufferedWriter bw = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(LOG_FILE_PATH, true), StandardCharsets.UTF_8))) {
            bw.write(msg);
            bw.newLine();
        } catch (IOException e) {
            System.err.println("日志写入失败：" + e.getMessage());
        }
    }

    // -------------------------- GUI界面初始化（核心：路径选择适配） --------------------------
    private void initGUI() {
        frame = new JFrame("安全文件传输工具（DES+MD5+RSA）");
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setSize(950, 750);
        frame.setLocationRelativeTo(null);

        // 主面板
        JPanel mainPanel = new JPanel(new BorderLayout(10, 10));
        mainPanel.setBorder(new EmptyBorder(10, 10, 10, 10));
        frame.setContentPane(mainPanel);

        // 1. 顶部功能按钮（含日志下载）
        JPanel btnPanel = new JPanel(new FlowLayout(FlowLayout.CENTER, 15, 10));
        JButton genKeyBtn = new JButton("生成RSA密钥对");
        JButton encryptBtn = new JButton("加密文件");
        JButton decryptBtn = new JButton("解密文件");
        JButton downloadLogBtn = new JButton("下载日志文件");
        btnPanel.add(genKeyBtn);
        btnPanel.add(encryptBtn);
        btnPanel.add(decryptBtn);
        btnPanel.add(downloadLogBtn);
        mainPanel.add(btnPanel, BorderLayout.NORTH);

        // 2. 中部参数输入区（密钥选择+加密+解密）
        JPanel inputPanel = new JPanel(new GridLayout(3, 1, 10, 10));
        inputPanel.add(createKeySelectPanel()); // 密钥选择（默认/自定义）
        inputPanel.add(createEncryptPanel()); // 加密参数（路径支持浏览）
        inputPanel.add(createDecryptPanel()); // 解密参数（路径支持浏览）
        mainPanel.add(inputPanel, BorderLayout.CENTER);

        // 3. 底部日志区（中文字体+滚动）
        JPanel logPanel = new JPanel(new BorderLayout(5, 5));
        logPanel.setBorder(new EmptyBorder(5, 0, 0, 0));
        logPanel.add(new JLabel("操作日志（中文支持）："), BorderLayout.NORTH);
        logTextArea = new JTextArea();
        logTextArea.setEditable(false);
        logTextArea.setFont(new Font("微软雅黑", Font.PLAIN, 12));
        logTextArea.setLineWrap(false);
        globalLogArea = logTextArea;
        JScrollPane logScrollPane = new JScrollPane(logTextArea);
        logScrollPane.setPreferredSize(new Dimension(0, 280));
        logPanel.add(logScrollPane, BorderLayout.CENTER);
        mainPanel.add(logPanel, BorderLayout.SOUTH);

        // 绑定事件与初始化默认文件夹
        bindEvents(genKeyBtn, encryptBtn, decryptBtn, downloadLogBtn);
        createDefaultFolder();
    }

    // 1. 密钥选择面板（默认路径+自定义浏览）
    private JPanel createKeySelectPanel() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(BorderFactory.createTitledBorder("RSA密钥选择（默认：" + DEFAULT_FOLDER + "）"));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 5, 5, 5);
        gbc.anchor = GridBagConstraints.WEST;

        // 公钥选择
        gbc.gridx = 0;
        gbc.gridy = 0;
        panel.add(new JLabel("RSA公钥文件："), gbc);
        gbc.gridx = 1;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1;
        String defaultPubKey = DEFAULT_FOLDER + File.separator + "rsa_public.key";
        rsaPubKeyField = new JTextField(defaultPubKey);
        panel.add(rsaPubKeyField, gbc);
        gbc.gridx = 2;
        gbc.fill = GridBagConstraints.NONE;
        gbc.weightx = 0;
        JButton browsePubBtn = new JButton("浏览");
        browsePubBtn.addActionListener(e -> selectKeyFile(rsaPubKeyField));
        panel.add(browsePubBtn, gbc);

        // 私钥选择
        gbc.gridx = 0;
        gbc.gridy = 1;
        panel.add(new JLabel("RSA私钥文件："), gbc);
        gbc.gridx = 1;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1;
        String defaultPriKey = DEFAULT_FOLDER + File.separator + "rsa_private.key";
        rsaPriKeyField = new JTextField(defaultPriKey);
        panel.add(rsaPriKeyField, gbc);
        gbc.gridx = 2;
        gbc.fill = GridBagConstraints.NONE;
        gbc.weightx = 0;
        JButton browsePriBtn = new JButton("浏览");
        browsePriBtn.addActionListener(e -> selectKeyFile(rsaPriKeyField));
        panel.add(browsePriBtn, gbc);

        return panel;
    }

    // 2. 加密面板（核心：输出路径支持“默认+自定义浏览”）
    private JPanel createEncryptPanel() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(BorderFactory.createTitledBorder("文件加密参数（默认输出：" + DEFAULT_FOLDER + "）"));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 5, 5, 5);
        gbc.anchor = GridBagConstraints.WEST;

        // 待加密文件（仅打开已存在文件）
        gbc.gridx = 0;
        gbc.gridy = 0;
        panel.add(new JLabel("待加密文件："), gbc);
        gbc.gridx = 1;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1;
        encryptInputField = new JTextField();
        panel.add(encryptInputField, gbc);
        gbc.gridx = 2;
        gbc.fill = GridBagConstraints.NONE;
        gbc.weightx = 0;
        JButton browseInputBtn = new JButton("浏览");
        browseInputBtn.addActionListener(e -> selectFile(encryptInputField, false, "选择待加密文件"));
        panel.add(browseInputBtn, gbc);

        // 加密后输出文件（支持“默认路径+自定义浏览”）
        gbc.gridx = 0;
        gbc.gridy = 1;
        panel.add(new JLabel("加密后文件："), gbc);
        gbc.gridx = 1;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1;
        // 默认值：仅文件名（自动拼接默认文件夹）
        encryptOutputField = new JTextField("encrypted.dat");
        panel.add(encryptOutputField, gbc);
        gbc.gridx = 2;
        gbc.fill = GridBagConstraints.NONE;
        gbc.weightx = 0;
        JButton browseOutputBtn = new JButton("浏览");
        browseOutputBtn.addActionListener(e -> selectFile(encryptOutputField, true, "选择加密文件保存路径"));
        panel.add(browseOutputBtn, gbc);

        return panel;
    }

    // 3. 解密面板（核心：输出路径支持“默认+自定义浏览”）
    private JPanel createDecryptPanel() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(BorderFactory.createTitledBorder("文件解密参数（默认输出：" + DEFAULT_FOLDER + "）"));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 5, 5, 5);
        gbc.anchor = GridBagConstraints.WEST;

        // 待解密文件（仅打开已存在文件）
        gbc.gridx = 0;
        gbc.gridy = 0;
        panel.add(new JLabel("待解密文件："), gbc);
        gbc.gridx = 1;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1;
        decryptInputField = new JTextField();
        panel.add(decryptInputField, gbc);
        gbc.gridx = 2;
        gbc.fill = GridBagConstraints.NONE;
        gbc.weightx = 0;
        JButton browseInputBtn = new JButton("浏览");
        browseInputBtn.addActionListener(e -> selectFile(decryptInputField, false, "选择待解密文件"));
        panel.add(browseInputBtn, gbc);

        // 解密后输出文件（支持“默认路径+自定义浏览”）
        gbc.gridx = 0;
        gbc.gridy = 1;
        panel.add(new JLabel("解密后文件："), gbc);
        gbc.gridx = 1;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1;
        // 默认值：仅文件名（自动拼接默认文件夹）
        decryptOutputField = new JTextField("decrypted.txt");
        panel.add(decryptOutputField, gbc);
        gbc.gridx = 2;
        gbc.fill = GridBagConstraints.NONE;
        gbc.weightx = 0;
        JButton browseOutputBtn = new JButton("浏览");
        browseOutputBtn.addActionListener(e -> selectFile(decryptOutputField, true, "选择解密文件保存路径"));
        panel.add(browseOutputBtn, gbc);

        return panel;
    }

    // -------------------------- GUI事件绑定（路径逻辑适配） --------------------------
    private void bindEvents(JButton genKeyBtn, JButton encryptBtn, JButton decryptBtn, JButton downloadLogBtn) {
        // 1. 生成RSA密钥对（保存到默认文件夹）
        genKeyBtn.addActionListener(e -> new Thread(() -> {
            try {
                log("开始生成RSA密钥对...");
                KeyPair keyPair = generateRSAKeyPair();
                saveRSAKey("rsa_public.key", keyPair.getPublic());
                saveRSAKey("rsa_private.key", keyPair.getPrivate());
                // 更新密钥输入框为默认路径
                rsaPubKeyField.setText(DEFAULT_FOLDER + File.separator + "rsa_public.key");
                rsaPriKeyField.setText(DEFAULT_FOLDER + File.separator + "rsa_private.key");
                log("RSA密钥对生成完成！");
                JOptionPane.showMessageDialog(frame, "密钥生成成功（保存到：" + DEFAULT_FOLDER + "）", "成功",
                        JOptionPane.INFORMATION_MESSAGE);
            } catch (Exception ex) {
                log("生成密钥失败：" + ex.getMessage());
                JOptionPane.showMessageDialog(frame, "生成密钥失败：" + ex.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
            }
        }).start());

        // 2. 加密文件（支持默认/自定义路径）
        encryptBtn.addActionListener(e -> new Thread(() -> {
            String inputPath = encryptInputField.getText().trim();
            String outputPath = encryptOutputField.getText().trim();
            String pubKeyPath = rsaPubKeyField.getText().trim();

            // 输入校验
            if (inputPath.isEmpty()) {
                JOptionPane.showMessageDialog(frame, "请选择待加密文件！", "提示", JOptionPane.WARNING_MESSAGE);
                return;
            }
            if (outputPath.isEmpty()) {
                outputPath = "encrypted.dat"; // 兜底默认文件名
                encryptOutputField.setText(outputPath);
            }
            if (!new File(inputPath).exists()) {
                JOptionPane.showMessageDialog(frame, "待加密文件不存在：" + inputPath, "错误", JOptionPane.ERROR_MESSAGE);
                return;
            }

            try {
                log("开始加密文件...");
                PublicKey pubKey = loadRSAPublicKey(pubKeyPath);
                encryptFile(inputPath, outputPath, pubKey);
                JOptionPane
                        .showMessageDialog(frame,
                                "加密成功！\n文件路径：" + (outputPath.contains(File.separator) ? outputPath
                                        : DEFAULT_FOLDER + File.separator + outputPath),
                                "成功", JOptionPane.INFORMATION_MESSAGE);
            } catch (Exception ex) {
                log("加密失败：" + ex.getMessage());
                JOptionPane.showMessageDialog(frame, "加密失败：" + ex.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
            }
        }).start());

        // 3. 解密文件（支持默认/自定义路径）
        decryptBtn.addActionListener(e -> new Thread(() -> {
            String inputPath = decryptInputField.getText().trim();
            String outputPath = decryptOutputField.getText().trim();
            String priKeyPath = rsaPriKeyField.getText().trim();

            // 输入校验
            if (inputPath.isEmpty()) {
                JOptionPane.showMessageDialog(frame, "请选择待解密文件！", "提示", JOptionPane.WARNING_MESSAGE);
                return;
            }
            if (outputPath.isEmpty()) {
                outputPath = "decrypted.txt"; // 兜底默认文件名
                decryptOutputField.setText(outputPath);
            }
            if (!new File(inputPath).exists()) {
                JOptionPane.showMessageDialog(frame, "待解密文件不存在：" + inputPath, "错误", JOptionPane.ERROR_MESSAGE);
                return;
            }

            try {
                log("开始解密文件...");
                PrivateKey priKey = loadRSAPrivateKey(priKeyPath);
                decryptFile(inputPath, outputPath, priKey);
                JOptionPane
                        .showMessageDialog(frame,
                                "解密成功！\n文件路径：" + (outputPath.contains(File.separator) ? outputPath
                                        : DEFAULT_FOLDER + File.separator + outputPath),
                                "成功", JOptionPane.INFORMATION_MESSAGE);
            } catch (Exception ex) {
                log("解密失败：" + ex.getMessage());
                JOptionPane.showMessageDialog(frame, "解密失败：" + ex.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
            }
        }).start());

        // 4. 日志下载（导出到自定义路径）
        downloadLogBtn.addActionListener(e -> {
            if (!new File(LOG_FILE_PATH).exists()) {
                JOptionPane.showMessageDialog(frame, "暂无日志记录（未执行任何操作）", "提示", JOptionPane.WARNING_MESSAGE);
                return;
            }

            JFileChooser chooser = new JFileChooser();
            chooser.setDialogTitle("下载日志文件");
            chooser.setSelectedFile(new File("transfer_log.txt")); // 默认文件名
            int result = chooser.showSaveDialog(frame);

            if (result == JFileChooser.APPROVE_OPTION) {
                File saveFile = chooser.getSelectedFile();
                try {
                    Files.copy(Paths.get(LOG_FILE_PATH), Paths.get(saveFile.getAbsolutePath()));
                    JOptionPane.showMessageDialog(frame, "日志下载成功！\n路径：" + saveFile.getAbsolutePath(), "成功",
                            JOptionPane.INFORMATION_MESSAGE);
                } catch (IOException ex) {
                    JOptionPane.showMessageDialog(frame, "日志下载失败：" + ex.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
                }
            }
        });
    }

    // -------------------------- 工具方法（文件选择） --------------------------
    // 选择密钥文件（过滤.key格式）
    private void selectKeyFile(JTextField field) {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("选择RSA密钥文件");
        chooser.setFileFilter(new javax.swing.filechooser.FileFilter() {
            @Override
            public boolean accept(File f) {
                return f.isDirectory() || f.getName().toLowerCase().endsWith(".key");
            }

            @Override
            public String getDescription() {
                return "RSA密钥文件 (*.key)";
            }
        });
        int result = chooser.showOpenDialog(frame);
        if (result == JFileChooser.APPROVE_OPTION) {
            field.setText(chooser.getSelectedFile().getAbsolutePath());
        }
    }

    // 选择普通文件（打开/保存通用）
    private void selectFile(JTextField field, boolean isSave, String title) {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(title);
        // 保存模式：支持选择自定义路径+文件名
        if (isSave) {
            // 默认文件名（加密用encrypted.dat，解密用decrypted.txt）
            String defaultName = field == encryptOutputField ? "encrypted.dat" : "decrypted.txt";
            chooser.setSelectedFile(new File(defaultName));
            int result = chooser.showSaveDialog(frame);
            if (result == JFileChooser.APPROVE_OPTION) {
                field.setText(chooser.getSelectedFile().getAbsolutePath());
            }
        }
        // 打开模式：仅选择已存在的文件
        else {
            int result = chooser.showOpenDialog(frame);
            if (result == JFileChooser.APPROVE_OPTION) {
                field.setText(chooser.getSelectedFile().getAbsolutePath());
            }
        }
    }

    // -------------------------- 程序入口 --------------------------
    public static void main(String[] args) {
        createDefaultFolder(); // 初始化默认文件夹
        SwingUtilities.invokeLater(() -> {
            SecureFileTransfer tool = new SecureFileTransfer();
            tool.initGUI();
            tool.frame.setVisible(true);
        });
    }
}