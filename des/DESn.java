import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.swing.*;
import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

public class DESn extends JFrame {
    // 输入组件
    private JTextArea plaintextInput; // 明文输入框
    private JTextArea ciphertextInput; // 密文输入框
    private JTextField keyInput; // 密钥输入框
    private JTextField ivInput; // 初始向量输入框

    // 输出组件
    private JTextArea ciphertextOutput; // 密文输出框
    private JTextArea plaintextOutput1; // 手动解密明文输出框
    private JTextArea stdLibCiphertext; // 标准库加密密文
    private JTextArea stdLibPlaintext; // 标准库解密密文

    // DES核心常量（完整保留原逻辑）
    private static final int[] IP = { 58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30,
            22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
            53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7 };
    private static final int[] FP = { 40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54,
            22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34,
            2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25 };
    private static final int[] E = { 32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
            16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1 };
    private static final int[][][] S_BOXES = {
            { { 14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7 },
                    { 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8 },
                    { 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0 },
                    { 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13 } },
            { { 15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10 },
                    { 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5 },
                    { 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15 },
                    { 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9 } },
            { { 10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8 },
                    { 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1 },
                    { 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7 },
                    { 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12 } },
            { { 7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15 },
                    { 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9 },
                    { 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4 },
                    { 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14 } },
            { { 2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9 },
                    { 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6 },
                    { 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14 },
                    { 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3 } },
            { { 12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11 },
                    { 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8 },
                    { 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6 },
                    { 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13 } },
            { { 4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1 },
                    { 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6 },
                    { 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2 },
                    { 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12 } },
            { { 13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7 },
                    { 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2 },
                    { 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8 },
                    { 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11 } }
    };
    private static final int[] P = { 16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27,
            3, 9, 19, 13, 30, 6, 22, 11, 4, 25 };
    private static final int[] PC1 = { 57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27,
            19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
            21, 13, 5, 28, 20, 12, 4 };
    private static final int[] PC2 = { 14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20,
            13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32 };
    private static final int[] SHIFTS = { 1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1 };

    public DESn() {
        setTitle("DES加密解密工具");
        setSize(800, 700);
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLocationRelativeTo(null);
        setLayout(new BorderLayout(10, 10));
        JPanel contentPanel = (JPanel) getContentPane();
        contentPanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        // 顶部：密钥和IV区域
        JPanel keyIvPanel = new JPanel(new GridLayout(2, 2, 5, 5));
        keyIvPanel.setBorder(BorderFactory.createTitledBorder("密钥与初始向量（Base64格式）"));

        keyIvPanel.add(new JLabel("密钥:"));
        keyInput = new JTextField();
        keyIvPanel.add(keyInput);

        keyIvPanel.add(new JLabel("初始向量:"));
        ivInput = new JTextField();
        keyIvPanel.add(ivInput);

        add(keyIvPanel, BorderLayout.NORTH);

        // 中部：输入输出区域（分左右两栏）
        JPanel centerPanel = new JPanel(new GridLayout(1, 2, 10, 10));

        // 左栏：加密相关
        JPanel encryptPanel = new JPanel(new GridLayout(2, 1, 5, 5));
        encryptPanel.setBorder(BorderFactory.createTitledBorder("加密操作"));

        JPanel plaintextInputPanel = new JPanel(new BorderLayout(5, 5));
        plaintextInputPanel.add(new JLabel("明文输入:"), BorderLayout.NORTH);
        plaintextInput = new JTextArea();
        plaintextInputPanel.add(new JScrollPane(plaintextInput), BorderLayout.CENTER);

        JPanel ciphertextOutputPanel = new JPanel(new BorderLayout(5, 5));
        ciphertextOutputPanel.add(new JLabel("密文输出:"), BorderLayout.NORTH);
        ciphertextOutput = new JTextArea();
        ciphertextOutput.setEditable(false);
        ciphertextOutputPanel.add(new JScrollPane(ciphertextOutput), BorderLayout.CENTER);

        encryptPanel.add(plaintextInputPanel);
        encryptPanel.add(ciphertextOutputPanel);

        // 右栏：解密相关
        JPanel decryptPanel = new JPanel(new GridLayout(2, 1, 5, 5));
        decryptPanel.setBorder(BorderFactory.createTitledBorder("解密操作"));

        JPanel ciphertextInputPanel = new JPanel(new BorderLayout(5, 5));
        ciphertextInputPanel.add(new JLabel("密文输入:"), BorderLayout.NORTH);
        ciphertextInput = new JTextArea();
        ciphertextInputPanel.add(new JScrollPane(ciphertextInput), BorderLayout.CENTER);

        JPanel plaintextOutputPanel = new JPanel(new BorderLayout(5, 5));
        plaintextOutputPanel.add(new JLabel("手动解密密文输出:"), BorderLayout.NORTH);
        plaintextOutput1 = new JTextArea();
        plaintextOutput1.setEditable(false);
        plaintextOutputPanel.add(new JScrollPane(plaintextOutput1), BorderLayout.CENTER);

        decryptPanel.add(ciphertextInputPanel);
        decryptPanel.add(plaintextOutputPanel);

        centerPanel.add(encryptPanel);
        centerPanel.add(decryptPanel);
        add(centerPanel, BorderLayout.CENTER);

        // 底部：标准库验证区域
        JPanel stdLibPanel = new JPanel(new GridLayout(2, 1, 5, 5));
        stdLibPanel.setBorder(BorderFactory.createTitledBorder("标准库验证结果"));

        JPanel stdCipherPanel = new JPanel(new BorderLayout(5, 5));
        stdCipherPanel.add(new JLabel("标准库加密密文:"), BorderLayout.NORTH);
        stdLibCiphertext = new JTextArea();
        stdLibCiphertext.setEditable(false);
        stdCipherPanel.add(new JScrollPane(stdLibCiphertext), BorderLayout.CENTER);

        JPanel stdPlainPanel = new JPanel(new BorderLayout(5, 5));
        stdPlainPanel.add(new JLabel("标准库解密密文:"), BorderLayout.NORTH);
        stdLibPlaintext = new JTextArea();
        stdLibPlaintext.setEditable(false);
        stdPlainPanel.add(new JScrollPane(stdLibPlaintext), BorderLayout.CENTER);

        stdLibPanel.add(stdCipherPanel);
        stdLibPanel.add(stdPlainPanel);
        add(stdLibPanel, BorderLayout.SOUTH);

        // 按钮区域
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.CENTER, 10, 10));
        JButton genKeyBtn = new JButton("生成随机密钥和IV");
        JButton encryptBtn = new JButton("加密");
        JButton decryptBtn = new JButton("解密");
        JButton copyEncryptBtn = new JButton("复制密文到解密输入");

        buttonPanel.add(genKeyBtn);
        buttonPanel.add(encryptBtn);
        buttonPanel.add(decryptBtn);
        buttonPanel.add(copyEncryptBtn);
        add(buttonPanel, BorderLayout.EAST);

        // 事件监听
        genKeyBtn.addActionListener(e -> generateRandomKeyAndIV());
        encryptBtn.addActionListener(e -> performEncryption());
        decryptBtn.addActionListener(e -> performDecryption());
        copyEncryptBtn.addActionListener(e -> {
            ciphertextInput.setText(ciphertextOutput.getText());
        });

        // 初始化生成密钥
        generateRandomKeyAndIV();
    }

    // 生成随机密钥和IV
    private void generateRandomKeyAndIV() {
        try {
            // 生成密钥
            KeyGenerator keyGen = KeyGenerator.getInstance("DES");
            keyGen.init(56);
            SecretKey secretKey = keyGen.generateKey();
            byte[] keyBytes = secretKey.getEncoded();

            // 生成IV
            byte[] ivBytes = new byte[8];
            new SecureRandom().nextBytes(ivBytes);

            // 显示到输入框
            keyInput.setText(Base64.getEncoder().encodeToString(keyBytes));
            ivInput.setText(Base64.getEncoder().encodeToString(ivBytes));
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "生成密钥失败: " + ex.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
        }
    }

    // 执行加密操作
    private void performEncryption() {
        try {
            // 验证输入
            String plaintext = plaintextInput.getText().trim();
            String keyStr = keyInput.getText().trim();
            String ivStr = ivInput.getText().trim();

            if (plaintext.isEmpty() || keyStr.isEmpty() || ivStr.isEmpty()) {
                JOptionPane.showMessageDialog(this, "请完善明文、密钥和初始向量", "提示", JOptionPane.WARNING_MESSAGE);
                return;
            }

            // 转换密钥和IV
            byte[] keyBytes = Base64.getDecoder().decode(keyStr);
            byte[] ivBytes = Base64.getDecoder().decode(ivStr);
            if (keyBytes.length != 8) {
                JOptionPane.showMessageDialog(this, "密钥必须是8字节（Base64约12字符）", "错误", JOptionPane.ERROR_MESSAGE);
                return;
            }
            if (ivBytes.length != 8) {
                JOptionPane.showMessageDialog(this, "初始向量必须是8字节（Base64约12字符）", "错误", JOptionPane.ERROR_MESSAGE);
                return;
            }

            // 手动加密
            byte[] plaintextBytes = plaintext.getBytes(StandardCharsets.UTF_8);
            byte[] paddedPlaintext = addPKCS5Padding(plaintextBytes, 8);
            byte[] ciphertextBytes = cbcEncrypt(paddedPlaintext, keyBytes, ivBytes);
            String manualCipher = Base64.getEncoder().encodeToString(ciphertextBytes);
            ciphertextOutput.setText(manualCipher);

            // 标准库加密（验证用）
            SecretKey secretKey = new javax.crypto.spec.SecretKeySpec(keyBytes, "DES");
            IvParameterSpec iv = new IvParameterSpec(ivBytes);
            javax.crypto.Cipher encryptCipher = javax.crypto.Cipher.getInstance("DES/CBC/PKCS5Padding");
            encryptCipher.init(javax.crypto.Cipher.ENCRYPT_MODE, secretKey, iv);
            byte[] stdCipherBytes = encryptCipher.doFinal(plaintextBytes);
            stdLibCiphertext.setText(Base64.getEncoder().encodeToString(stdCipherBytes));

        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "加密失败: " + ex.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
        }
    }

    // 执行解密操作
    private void performDecryption() {
        try {
            // 验证输入
            String ciphertext = ciphertextInput.getText().trim();
            String keyStr = keyInput.getText().trim();
            String ivStr = ivInput.getText().trim();

            if (ciphertext.isEmpty() || keyStr.isEmpty() || ivStr.isEmpty()) {
                JOptionPane.showMessageDialog(this, "请完善密文、密钥和初始向量", "提示", JOptionPane.WARNING_MESSAGE);
                return;
            }

            // 转换密钥、IV和密文
            byte[] keyBytes = Base64.getDecoder().decode(keyStr);
            byte[] ivBytes = Base64.getDecoder().decode(ivStr);
            byte[] ciphertextBytes = Base64.getDecoder().decode(ciphertext);

            // 手动解密
            byte[] decryptedBytes = cbcDecrypt(ciphertextBytes, keyBytes, ivBytes);
            byte[] unpaddedBytes = removePKCS5Padding(decryptedBytes);
            plaintextOutput1.setText(new String(unpaddedBytes, StandardCharsets.UTF_8));

            // 标准库解密（验证用）
            SecretKey secretKey = new javax.crypto.spec.SecretKeySpec(keyBytes, "DES");
            IvParameterSpec iv = new IvParameterSpec(ivBytes);
            javax.crypto.Cipher decryptCipher = javax.crypto.Cipher.getInstance("DES/CBC/PKCS5Padding");
            decryptCipher.init(javax.crypto.Cipher.DECRYPT_MODE, secretKey, iv);
            byte[] stdPlainBytes = decryptCipher.doFinal(ciphertextBytes);
            stdLibPlaintext.setText(new String(stdPlainBytes, StandardCharsets.UTF_8));

        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "解密失败: " + ex.getMessage(), "错误", JOptionPane.ERROR_MESSAGE);
        }
    }

    // 以下为核心加密解密方法（保持原逻辑不变）
    private static byte[] addPKCS5Padding(byte[] data, int blockSize) {
        int paddingLength = blockSize - (data.length % blockSize);
        if (paddingLength == 0)
            paddingLength = blockSize;
        byte[] paddedData = new byte[data.length + paddingLength];
        System.arraycopy(data, 0, paddedData, 0, data.length);
        for (int i = 0; i < paddingLength; i++) {
            paddedData[data.length + i] = (byte) paddingLength;
        }
        return paddedData;
    }

    private static byte[] cbcEncrypt(byte[] paddedPlaintext, byte[] keyBytes, byte[] ivBytes) {
        int blockSize = 8;
        byte[] ciphertextBytes = new byte[paddedPlaintext.length];
        byte[] previousBlock = ivBytes.clone();
        long key = bytesToLong(keyBytes);
        long[] roundKeys = generateRoundKeys(key);

        for (int i = 0; i < paddedPlaintext.length; i += blockSize) {
            byte[] currentBlock = new byte[blockSize];
            System.arraycopy(paddedPlaintext, i, currentBlock, 0, blockSize);
            byte[] xorResult = xorBytes(currentBlock, previousBlock);
            byte[] encryptedBlock = desBlockEncrypt(xorResult, roundKeys);
            System.arraycopy(encryptedBlock, 0, ciphertextBytes, i, blockSize);
            previousBlock = encryptedBlock;
        }
        return ciphertextBytes;
    }

    private static byte[] desBlockEncrypt(byte[] block, long[] roundKeys) {
        long blockLong = bytesToLong(block);
        long ipResult = permute(blockLong, IP, 64);
        long left = (ipResult >> 32) & 0xFFFFFFFFL;
        long right = ipResult & 0xFFFFFFFFL;

        for (int i = 0; i < 16; i++) {
            long tempRight = right;
            long expandedRight = permute(right, E, 32);
            long xorWithKey = expandedRight ^ roundKeys[i];
            long sBoxResult = sBoxSubstitution(xorWithKey);
            long pResult = permute(sBoxResult, P, 32);
            right = left ^ pResult;
            left = tempRight;
        }

        long combined = (right << 32) | left;
        long fpResult = permute(combined, FP, 64);
        return longToBytes(fpResult);
    }

    private static long[] generateRoundKeys(long key) {
        long pc1Result = permute(key, PC1, 64);
        long leftKey = (pc1Result >> 28) & 0xFFFFFFFL;
        long rightKey = pc1Result & 0xFFFFFFFL;
        long[] roundKeys = new long[16];

        for (int i = 0; i < 16; i++) {
            leftKey = rotateLeft(leftKey, SHIFTS[i], 28);
            rightKey = rotateLeft(rightKey, SHIFTS[i], 28);
            long combinedKey = (leftKey << 28) | rightKey;
            roundKeys[i] = permute(combinedKey, PC2, 56);
        }
        return roundKeys;
    }

    private static long sBoxSubstitution(long input) {
        long result = 0;
        for (int i = 0; i < 8; i++) {
            long sixBits = (input >> (42 - i * 6)) & 0x3FL;
            int row = ((int) ((sixBits >> 5) & 0x1L)) << 1 | (int) (sixBits & 0x1L);
            int col = (int) ((sixBits >> 1) & 0xFL);
            result = (result << 4) | S_BOXES[i][row][col];
        }
        return result;
    }

    private static long permute(long input, int[] permutationTable, int inputLength) {
        long result = 0;
        for (int i = 0; i < permutationTable.length; i++) {
            int bitPosition = inputLength - permutationTable[i];
            long bit = (input >> bitPosition) & 0x1L;
            result = (result << 1) | bit;
        }
        return result;
    }

    private static long rotateLeft(long value, int shift, int bitLength) {
        long mask = (1L << bitLength) - 1;
        value &= mask;
        return ((value << shift) | (value >> (bitLength - shift))) & mask;
    }

    private static byte[] xorBytes(byte[] a, byte[] b) {
        if (a.length != b.length)
            throw new IllegalArgumentException("数组长度必须一致");
        byte[] result = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            result[i] = (byte) (a[i] ^ b[i]);
        }
        return result;
    }

    private static long bytesToLong(byte[] bytes) {
        if (bytes.length != 8)
            throw new IllegalArgumentException("必须是8字节数组");
        long result = 0;
        for (byte b : bytes) {
            result = (result << 8) | (b & 0xFFL);
        }
        return result;
    }

    private static byte[] longToBytes(long value) {
        byte[] bytes = new byte[8];
        for (int i = 7; i >= 0; i--) {
            bytes[i] = (byte) (value & 0xFFL);
            value >>= 8;
        }
        return bytes;
    }

    private static byte[] cbcDecrypt(byte[] ciphertextBytes, byte[] keyBytes, byte[] ivBytes) {
        int blockSize = 8;
        byte[] plaintextBytes = new byte[ciphertextBytes.length];
        byte[] previousBlock = ivBytes.clone();
        long key = bytesToLong(keyBytes);
        long[] roundKeys = generateRoundKeys(key);

        for (int i = 0; i < ciphertextBytes.length; i += blockSize) {
            byte[] currentBlock = new byte[blockSize];
            System.arraycopy(ciphertextBytes, i, currentBlock, 0, blockSize);
            byte[] decryptedBlock = desBlockDecrypt(currentBlock, roundKeys);
            byte[] xorResult = xorBytes(decryptedBlock, previousBlock);
            System.arraycopy(xorResult, 0, plaintextBytes, i, blockSize);
            previousBlock = currentBlock;
        }
        return plaintextBytes;
    }

    private static byte[] desBlockDecrypt(byte[] block, long[] roundKeys) {
        long blockLong = bytesToLong(block);
        long ipResult = permute(blockLong, IP, 64);
        long left = (ipResult >> 32) & 0xFFFFFFFFL;
        long right = ipResult & 0xFFFFFFFFL;

        for (int i = 15; i >= 0; i--) {
            long tempRight = right;
            long expandedRight = permute(right, E, 32);
            long xorWithKey = expandedRight ^ roundKeys[i];
            long sBoxResult = sBoxSubstitution(xorWithKey);
            long pResult = permute(sBoxResult, P, 32);
            right = left ^ pResult;
            left = tempRight;
        }

        long combined = (right << 32) | left;
        long fpResult = permute(combined, FP, 64);
        return longToBytes(fpResult);
    }

    private static byte[] removePKCS5Padding(byte[] paddedData) {
        if (paddedData.length == 0)
            return paddedData;
        int paddingLength = paddedData[paddedData.length - 1] & 0xFF;
        if (paddingLength < 1 || paddingLength > 8 || paddingLength > paddedData.length) {
            throw new IllegalArgumentException("无效的填充数据");
        }
        for (int i = paddedData.length - paddingLength; i < paddedData.length; i++) {
            if ((paddedData[i] & 0xFF) != paddingLength) {
                throw new IllegalArgumentException("无效的填充数据");
            }
        }
        byte[] unpadded = new byte[paddedData.length - paddingLength];
        System.arraycopy(paddedData, 0, unpadded, 0, unpadded.length);
        return unpadded;
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            new DESn().setVisible(true);
        });
    }
}