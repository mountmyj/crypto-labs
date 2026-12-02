import javax.swing.*;
import java.awt.*;
import java.awt.datatransfer.Clipboard;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ActionEvent;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * RSA加解密工具：右侧参数展示区支持直接编辑参数
 * 核心功能：自动生成密钥、右侧参数区编辑参数、自定义加密/解密
 */
public class RSA_tool extends JFrame {
    // 界面组件 - 输入输出区
    private final JTextField keySizeField;
    private final JTextArea plainInputArea;
    private final JTextArea customCipherOutputArea;
    private final JTextArea cipherInputArea;
    private final JTextArea customPlainOutputArea;

    // 界面组件 - 密钥参数编辑区（右侧，支持直接修改）
    private final JTextArea modulusArea;
    private final JTextArea pubExponentArea;
    private final JTextArea privExponentArea;
    private final JTextArea primePArea;
    private final JTextArea primeQArea;
    private final JTextArea primeExponentPArea;
    private final JTextArea primeExponentQArea;
    private final JTextArea crtCoeffArea;
    private final JButton applyParamBtn; // 应用修改的参数按钮

    // 核心密钥对象
    private RSAn customRSA;

    public RSA_tool() {
        // 1. 初始化所有界面组件
        // 自动生成密钥相关
        keySizeField = new JTextField("2048");
        // 加解密输入输出
        plainInputArea = new JTextArea(3, 20);
        customCipherOutputArea = new JTextArea(3, 20);
        cipherInputArea = new JTextArea(3, 20);
        customPlainOutputArea = new JTextArea(3, 20);

        // 右侧参数编辑区（支持直接修改）
        modulusArea = new JTextArea(2, 30);
        pubExponentArea = new JTextArea(2, 30);
        privExponentArea = new JTextArea(2, 30);
        primePArea = new JTextArea(2, 30);
        primeQArea = new JTextArea(2, 30);
        primeExponentPArea = new JTextArea(2, 30);
        primeExponentQArea = new JTextArea(2, 30);
        crtCoeffArea = new JTextArea(2, 30);
        applyParamBtn = new JButton("应用修改的参数");
        applyParamBtn.addActionListener(this::applyModifiedParams);

        // 2. 窗口基础配置
        setTitle("RSA加解密工具（右侧参数区可编辑）");
        setSize(1600, 900);
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setLayout(new BorderLayout(10, 10));
        setLocationRelativeTo(null);

        // 3. 组装界面面板
        add(createTopPanel(), BorderLayout.NORTH);
        add(createCenterSplitPanel(), BorderLayout.CENTER);
    }

    /**
     * 创建顶部面板：仅保留自动生成密钥功能
     */
    private JPanel createTopPanel() {
        JPanel topPanel = new JPanel(new GridLayout(1, 4, 15, 10));
        topPanel.setBorder(BorderFactory.createTitledBorder("自动生成RSA密钥"));
        topPanel.setPreferredSize(new Dimension(0, 80));

        JLabel keySizeLabel = new JLabel("密钥长度(2048/4096):", SwingConstants.CENTER);
        JButton genKeyBtn = new JButton("生成密钥对");
        genKeyBtn.addActionListener(this::generateRSAKeyPair);
        genKeyBtn.setFont(new Font("微软雅黑", Font.BOLD, 14));

        topPanel.add(keySizeLabel);
        topPanel.add(keySizeField);
        topPanel.add(genKeyBtn);
        topPanel.add(new JLabel("自动生成随机密钥", SwingConstants.CENTER));
        return topPanel;
    }

    /**
     * 创建中间分割面板：左侧加解密，右侧参数编辑区
     */
    private JSplitPane createCenterSplitPanel() {
        JSplitPane centerSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        centerSplit.setDividerLocation(700);
        centerSplit.setLeftComponent(createEncryptDecryptPanel());
        centerSplit.setRightComponent(createParamEditPanel());
        return centerSplit;
    }

    /**
     * 创建自定义加解密操作面板（左侧）
     */
    private JPanel createEncryptDecryptPanel() {
        JPanel panel = new JPanel(new GridLayout(4, 1, 10, 10));
        panel.setBorder(BorderFactory.createTitledBorder("自定义RSA加解密操作"));

        // 1. 明文输入区
        JPanel plainInputPanel = new JPanel(new BorderLayout());
        plainInputPanel.setBorder(BorderFactory.createTitledBorder("明文输入"));
        plainInputArea.setLineWrap(true);
        plainInputArea.setWrapStyleWord(true);
        plainInputArea.setFont(new Font("等线", Font.PLAIN, 14));
        JScrollPane plainScroll = new JScrollPane(plainInputArea);
        JButton copyPlainBtn = new JButton("复制明文");
        copyPlainBtn.addActionListener(e -> copyToClipboard(plainInputArea.getText()));
        plainInputPanel.add(plainScroll, BorderLayout.CENTER);
        plainInputPanel.add(copyPlainBtn, BorderLayout.EAST);
        panel.add(plainInputPanel);

        // 2. 自定义加密输出区
        JPanel cipherOutputPanel = new JPanel(new BorderLayout());
        cipherOutputPanel.setBorder(BorderFactory.createTitledBorder("自定义加密密文（Base64）"));
        customCipherOutputArea.setLineWrap(true);
        customCipherOutputArea.setWrapStyleWord(true);
        customCipherOutputArea.setFont(new Font("等线", Font.PLAIN, 14));
        JScrollPane cipherScroll = new JScrollPane(customCipherOutputArea);
        JButton encryptBtn = new JButton("执行自定义加密");
        encryptBtn.addActionListener(this::doCustomEncrypt);
        JButton copyCipherBtn = new JButton("复制密文");
        copyCipherBtn.addActionListener(e -> copyToClipboard(customCipherOutputArea.getText()));
        JPanel cipherBtnPanel = new JPanel(new GridLayout(1, 2));
        cipherBtnPanel.add(encryptBtn);
        cipherBtnPanel.add(copyCipherBtn);
        cipherOutputPanel.add(cipherScroll, BorderLayout.CENTER);
        cipherOutputPanel.add(cipherBtnPanel, BorderLayout.EAST);
        panel.add(cipherOutputPanel);

        // 3. 密文输入区
        JPanel cipherInputPanel = new JPanel(new BorderLayout());
        cipherInputPanel.setBorder(BorderFactory.createTitledBorder("密文输入（Base64）"));
        cipherInputArea.setLineWrap(true);
        cipherInputArea.setWrapStyleWord(true);
        cipherInputArea.setFont(new Font("等线", Font.PLAIN, 14));
        JScrollPane cipherInScroll = new JScrollPane(cipherInputArea);
        JButton pasteCipherBtn = new JButton("粘贴加密密文");
        pasteCipherBtn.addActionListener(e -> cipherInputArea.setText(customCipherOutputArea.getText()));
        cipherInputPanel.add(cipherInScroll, BorderLayout.CENTER);
        cipherInputPanel.add(pasteCipherBtn, BorderLayout.EAST);
        panel.add(cipherInputPanel);

        // 4. 自定义解密输出区
        JPanel plainOutputPanel = new JPanel(new BorderLayout());
        plainOutputPanel.setBorder(BorderFactory.createTitledBorder("自定义解密明文"));
        customPlainOutputArea.setLineWrap(true);
        customPlainOutputArea.setWrapStyleWord(true);
        customPlainOutputArea.setFont(new Font("等线", Font.PLAIN, 14));
        JScrollPane plainOutScroll = new JScrollPane(customPlainOutputArea);
        JButton decryptBtn = new JButton("执行自定义解密");
        decryptBtn.addActionListener(this::doCustomDecrypt);
        JButton copyDecryptBtn = new JButton("复制解密明文");
        copyDecryptBtn.addActionListener(e -> copyToClipboard(customPlainOutputArea.getText()));
        JPanel plainBtnPanel = new JPanel(new GridLayout(1, 2));
        plainBtnPanel.add(decryptBtn);
        plainBtnPanel.add(copyDecryptBtn);
        plainOutputPanel.add(plainOutScroll, BorderLayout.CENTER);
        plainOutputPanel.add(plainBtnPanel, BorderLayout.EAST);
        panel.add(plainOutputPanel);

        return panel;
    }

    /**
     * 创建右侧参数编辑面板（支持直接修改+应用）
     */
    private JPanel createParamEditPanel() {
        JPanel panel = new JPanel(new GridLayout(9, 1, 5, 5));
        panel.setBorder(BorderFactory.createTitledBorder("RSA核心参数（可直接编辑，编辑后点击“应用”）"));

        // 配置每个参数的文本框（支持编辑）
        initParamTextArea(modulusArea, "模数(Modulus)（十进制/16进制以0x开头）");
        initParamTextArea(pubExponentArea, "公钥指数(Public Exponent)（默认65537）");
        initParamTextArea(privExponentArea, "私钥指数(Private Exponent)");
        initParamTextArea(primePArea, "素数P(Prime P)");
        initParamTextArea(primeQArea, "素数Q(Prime Q)");
        initParamTextArea(primeExponentPArea, "素数指数dP(Prime Exponent P)");
        initParamTextArea(primeExponentQArea, "素数指数dQ(Prime Exponent Q)");
        initParamTextArea(crtCoeffArea, "CRT系数(Coefficient)");

        // 添加参数文本框和应用按钮
        panel.add(new JScrollPane(modulusArea));
        panel.add(new JScrollPane(pubExponentArea));
        panel.add(new JScrollPane(privExponentArea));
        panel.add(new JScrollPane(primePArea));
        panel.add(new JScrollPane(primeQArea));
        panel.add(new JScrollPane(primeExponentPArea));
        panel.add(new JScrollPane(primeExponentQArea));
        panel.add(new JScrollPane(crtCoeffArea));
        panel.add(applyParamBtn);

        return panel;
    }

    /**
     * 初始化参数文本框（支持编辑）
     */
    private void initParamTextArea(JTextArea area, String title) {
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setEditable(true); // 关键：设置为可编辑
        area.setFont(new Font("等线", Font.PLAIN, 12));
        area.setBorder(BorderFactory.createTitledBorder(title));
    }

    /**
     * 复制文本到系统剪贴板
     */
    private void copyToClipboard(String text) {
        if (text == null || text.isEmpty()) {
            JOptionPane.showMessageDialog(this, "复制内容为空！", "提示", JOptionPane.WARNING_MESSAGE);
            return;
        }
        StringSelection selection = new StringSelection(text);
        Clipboard clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();
        clipboard.setContents(selection, null);
        JOptionPane.showMessageDialog(this, "复制成功！", "提示", JOptionPane.INFORMATION_MESSAGE);
    }

    /**
     * 自动生成RSA密钥对
     */
    private void generateRSAKeyPair(ActionEvent e) {
        try {
            int keySize = Integer.parseInt(keySizeField.getText().trim());
            if (keySize != 2048 && keySize != 4096) {
                JOptionPane.showMessageDialog(this, "仅支持2048/4096位密钥长度！", "错误", JOptionPane.ERROR_MESSAGE);
                return;
            }

            // 生成密钥并更新参数区
            customRSA = new RSAn(keySize);
            updateParamArea();
            clearAllTextArea();
            JOptionPane.showMessageDialog(this, "RSA密钥对生成成功！", "成功", JOptionPane.INFORMATION_MESSAGE);

        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "密钥生成失败：" + ex.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * 应用右侧参数区修改的参数
     */
    private void applyModifiedParams(ActionEvent e) {
        try {
            // 读取右侧编辑的参数
            BigInteger modulus = parseBigInteger(modulusArea.getText().trim(), "模数");
            BigInteger pubExponent = parseBigInteger(pubExponentArea.getText().trim(), "公钥指数");
            BigInteger privExponent = parseBigInteger(privExponentArea.getText().trim(), "私钥指数");
            BigInteger primeP = parseBigInteger(primePArea.getText().trim(), "素数P");
            BigInteger primeQ = parseBigInteger(primeQArea.getText().trim(), "素数Q");
            BigInteger dP = parseBigInteger(primeExponentPArea.getText().trim(), "dP");
            BigInteger dQ = parseBigInteger(primeExponentQArea.getText().trim(), "dQ");
            BigInteger crtCoeff = parseBigInteger(crtCoeffArea.getText().trim(), "CRT系数");

            // 构建RSA对象
            customRSA = new RSAn(modulus, pubExponent, privExponent, primeP, primeQ, dP, dQ, crtCoeff);
            clearAllTextArea();
            JOptionPane.showMessageDialog(this, "参数应用成功！", "成功", JOptionPane.INFORMATION_MESSAGE);

        } catch (IllegalArgumentException ex) {
            JOptionPane.showMessageDialog(this, "参数解析失败：" + ex.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "参数应用失败：" + ex.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * 解析字符串为BigInteger（支持十进制/16进制）
     */
    private BigInteger parseBigInteger(String text, String name) {
        if (text.isEmpty()) {
            throw new IllegalArgumentException(name + "不能为空！");
        }
        if (text.startsWith("0x") || text.startsWith("0X")) {
            return new BigInteger(text.substring(2), 16);
        } else {
            return new BigInteger(text);
        }
    }

    /**
     * 更新右侧参数区的内容（自动生成密钥后调用）
     */
    private void updateParamArea() {
        if (customRSA == null)
            return;
        modulusArea.setText(customRSA.getModulus().toString());
        pubExponentArea.setText(customRSA.getPublicExponent().toString());
        privExponentArea.setText(customRSA.getPrivateExponent().toString());
        primePArea.setText(customRSA.getPrimeP().toString());
        primeQArea.setText(customRSA.getPrimeQ().toString());
        primeExponentPArea.setText(customRSA.getPrimeExponentP().toString());
        primeExponentQArea.setText(customRSA.getPrimeExponentQ().toString());
        crtCoeffArea.setText(customRSA.getCrtCoefficient().toString());
    }

    /**
     * 清空加解密文本框
     */
    private void clearAllTextArea() {
        plainInputArea.setText("");
        customCipherOutputArea.setText("");
        cipherInputArea.setText("");
        customPlainOutputArea.setText("");
    }

    /**
     * 执行自定义加密
     */
    private void doCustomEncrypt(ActionEvent e) {
        if (customRSA == null) {
            JOptionPane.showMessageDialog(this, "请先生成/应用RSA密钥！", "提示", JOptionPane.WARNING_MESSAGE);
            return;
        }
        String plainText = plainInputArea.getText().trim();
        if (plainText.isEmpty()) {
            JOptionPane.showMessageDialog(this, "明文输入不能为空！", "提示", JOptionPane.WARNING_MESSAGE);
            return;
        }
        try {
            String cipherText = customRSA.encrypt(plainText);
            customCipherOutputArea.setText(cipherText);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "加密失败：" + ex.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * 执行自定义解密
     */
    private void doCustomDecrypt(ActionEvent e) {
        if (customRSA == null) {
            JOptionPane.showMessageDialog(this, "请先生成/应用RSA密钥！", "提示", JOptionPane.WARNING_MESSAGE);
            return;
        }
        String cipherText = cipherInputArea.getText().trim();
        if (cipherText.isEmpty()) {
            JOptionPane.showMessageDialog(this, "密文输入不能为空！", "提示", JOptionPane.WARNING_MESSAGE);
            return;
        }
        try {
            String plainText = customRSA.decrypt(cipherText);
            customPlainOutputArea.setText(plainText);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "解密失败：" + ex.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * 自定义RSA类（支持自动生成和手动参数）
     */
    static class RSAn {
        private final BigInteger modulus;
        private BigInteger publicExponent;
        private final BigInteger privateExponent;
        private final BigInteger primeP;
        private final BigInteger primeQ;
        private final BigInteger primeExponentP;
        private final BigInteger primeExponentQ;
        private final BigInteger crtCoefficient;

        /**
         * 自动生成密钥
         */
        public RSAn(int keySize) {
            SecureRandom random = new SecureRandom();
            primeP = BigInteger.probablePrime(keySize / 2, random);
            BigInteger tempQ;
            do {
                tempQ = BigInteger.probablePrime(keySize / 2, random);
            } while (primeP.equals(tempQ));
            primeQ = tempQ;

            modulus = primeP.multiply(primeQ);
            BigInteger phi = primeP.subtract(BigInteger.ONE).multiply(primeQ.subtract(BigInteger.ONE));
            publicExponent = BigInteger.valueOf(65537);
            while (phi.gcd(publicExponent).compareTo(BigInteger.ONE) != 0) {
                publicExponent = publicExponent.add(BigInteger.valueOf(2));
            }
            privateExponent = publicExponent.modInverse(phi);
            primeExponentP = privateExponent.mod(primeP.subtract(BigInteger.ONE));
            primeExponentQ = privateExponent.mod(primeQ.subtract(BigInteger.ONE));
            crtCoefficient = primeQ.modInverse(primeP);
        }

        /**
         * 手动参数构造
         */
        public RSAn(BigInteger modulus, BigInteger publicExponent, BigInteger privateExponent,
                BigInteger primeP, BigInteger primeQ, BigInteger primeExponentP,
                BigInteger primeExponentQ, BigInteger crtCoefficient) {
            // 一致性校验：参数不满足数学关系时直接报错，避免加解密静默输出乱码
            if (!primeP.multiply(primeQ).equals(modulus)) {
                throw new IllegalArgumentException("参数不一致：n ≠ p·q");
            }
            BigInteger phi = primeP.subtract(BigInteger.ONE).multiply(primeQ.subtract(BigInteger.ONE));
            if (!publicExponent.multiply(privateExponent).mod(phi).equals(BigInteger.ONE)) {
                throw new IllegalArgumentException("参数不一致：e·d ≢ 1 (mod φ(n))");
            }
            if (!privateExponent.mod(primeP.subtract(BigInteger.ONE)).equals(primeExponentP)) {
                throw new IllegalArgumentException("参数不一致：dP ≠ d mod (p-1)");
            }
            if (!privateExponent.mod(primeQ.subtract(BigInteger.ONE)).equals(primeExponentQ)) {
                throw new IllegalArgumentException("参数不一致：dQ ≠ d mod (q-1)");
            }
            if (!primeQ.modInverse(primeP).equals(crtCoefficient)) {
                throw new IllegalArgumentException("参数不一致：CRT系数 ≠ q⁻¹ mod p");
            }
            this.modulus = modulus;
            this.publicExponent = publicExponent;
            this.privateExponent = privateExponent;
            this.primeP = primeP;
            this.primeQ = primeQ;
            this.primeExponentP = primeExponentP;
            this.primeExponentQ = primeExponentQ;
            this.crtCoefficient = crtCoefficient;
        }

        /**
         * 加密方法
         */
        public String encrypt(String plaintext) {
            byte[] plainBytes = plaintext.getBytes(StandardCharsets.UTF_8);
            int keySizeBytes = (modulus.bitLength() + 7) / 8;
            int paddingLen = keySizeBytes - plainBytes.length - 3;
            if (paddingLen < 8) {
                throw new IllegalArgumentException("明文过长！");
            }

            byte[] em = new byte[keySizeBytes];
            em[0] = 0x00;
            em[1] = 0x02;
            SecureRandom random = new SecureRandom();
            for (int i = 2; i < 2 + paddingLen; i++) {
                do {
                    em[i] = (byte) random.nextInt();
                } while (em[i] == 0x00);
            }
            em[2 + paddingLen] = 0x00;
            System.arraycopy(plainBytes, 0, em, 3 + paddingLen, plainBytes.length);

            BigInteger msg = new BigInteger(1, em);
            BigInteger cipher = msg.modPow(publicExponent, modulus);
            byte[] cipherBytes = cipher.toByteArray();
            if (cipherBytes.length == keySizeBytes + 1 && cipherBytes[0] == 0) {
                cipherBytes = Arrays.copyOfRange(cipherBytes, 1, cipherBytes.length);
            } else if (cipherBytes.length < keySizeBytes) {
                byte[] padded = new byte[keySizeBytes];
                System.arraycopy(cipherBytes, 0, padded, keySizeBytes - cipherBytes.length, cipherBytes.length);
                cipherBytes = padded;
            }
            return Base64.getEncoder().encodeToString(cipherBytes);
        }

        /**
         * 解密方法
         */
        public String decrypt(String ciphertextBase64) {
            byte[] cipherBytes = Base64.getDecoder().decode(ciphertextBase64);
            BigInteger cipher = new BigInteger(1, cipherBytes);

            BigInteger m1 = cipher.modPow(primeExponentP, primeP);
            BigInteger m2 = cipher.modPow(primeExponentQ, primeQ);
            BigInteger h = m1.subtract(m2);
            if (h.compareTo(BigInteger.ZERO) < 0) {
                h = h.add(primeP);
            }
            h = h.multiply(crtCoefficient).mod(primeP);
            BigInteger plainBig = m2.add(h.multiply(primeQ));

            int keySizeBytes = (modulus.bitLength() + 7) / 8;
            byte[] em = plainBig.toByteArray();
            byte[] adjustedEm = new byte[keySizeBytes];
            if (em.length <= keySizeBytes) {
                System.arraycopy(em, 0, adjustedEm, keySizeBytes - em.length, em.length);
            } else {
                System.arraycopy(em, em.length - keySizeBytes, adjustedEm, 0, keySizeBytes);
            }

            if (adjustedEm[0] != 0x00 || adjustedEm[1] != 0x02) {
                throw new IllegalArgumentException("填充格式错误！");
            }
            int sepIdx = -1;
            for (int i = 2; i < adjustedEm.length; i++) {
                if (adjustedEm[i] == 0x00) {
                    sepIdx = i;
                    break;
                }
            }
            if (sepIdx == -1) {
                throw new IllegalArgumentException("未找到分隔符！");
            }
            byte[] plainBytes = new byte[adjustedEm.length - sepIdx - 1];
            System.arraycopy(adjustedEm, sepIdx + 1, plainBytes, 0, plainBytes.length);
            return new String(plainBytes, StandardCharsets.UTF_8);
        }

        // Getter方法
        public BigInteger getModulus() {
            return modulus;
        }

        public BigInteger getPublicExponent() {
            return publicExponent;
        }

        public BigInteger getPrivateExponent() {
            return privateExponent;
        }

        public BigInteger getPrimeP() {
            return primeP;
        }

        public BigInteger getPrimeQ() {
            return primeQ;
        }

        public BigInteger getPrimeExponentP() {
            return primeExponentP;
        }

        public BigInteger getPrimeExponentQ() {
            return primeExponentQ;
        }

        public BigInteger getCrtCoefficient() {
            return crtCoefficient;
        }
    }

    /**
     * 主方法
     */
    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> new RSA_tool().setVisible(true));
    }
}