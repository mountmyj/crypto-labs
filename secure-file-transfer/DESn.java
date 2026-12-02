package securefiletransfer;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Scanner;

// shortcut: DES 核心与 des/DESn.java 相同（一份 GUI 版、一份库版），引入构建工具时再抽共享包
public class DESn {

    // DES 初始置换表 (IP)
    private static final int[] IP = {
            58, 50, 42, 34, 26, 18, 10, 2,
            60, 52, 44, 36, 28, 20, 12, 4,
            62, 54, 46, 38, 30, 22, 14, 6,
            64, 56, 48, 40, 32, 24, 16, 8,
            57, 49, 41, 33, 25, 17, 9, 1,
            59, 51, 43, 35, 27, 19, 11, 3,
            61, 53, 45, 37, 29, 21, 13, 5,
            63, 55, 47, 39, 31, 23, 15, 7
    };

    // DES 最终置换表 (FP)
    private static final int[] FP = {
            40, 8, 48, 16, 56, 24, 64, 32,
            39, 7, 47, 15, 55, 23, 63, 31,
            38, 6, 46, 14, 54, 22, 62, 30,
            37, 5, 45, 13, 53, 21, 61, 29,
            36, 4, 44, 12, 52, 20, 60, 28,
            35, 3, 43, 11, 51, 19, 59, 27,
            34, 2, 42, 10, 50, 18, 58, 26,
            33, 1, 41, 9, 49, 17, 57, 25
    };

    // DES 扩展置换表 (E)
    private static final int[] E = {
            32, 1, 2, 3, 4, 5,
            4, 5, 6, 7, 8, 9,
            8, 9, 10, 11, 12, 13,
            12, 13, 14, 15, 16, 17,
            16, 17, 18, 19, 20, 21,
            20, 21, 22, 23, 24, 25,
            24, 25, 26, 27, 28, 29,
            28, 29, 30, 31, 32, 1
    };

    // DES S盒
    private static final int[][][] S_BOXES = {
            // S1
            {
                    { 14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7 },
                    { 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8 },
                    { 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0 },
                    { 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13 }
            },
            // S2
            {
                    { 15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10 },
                    { 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5 },
                    { 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15 },
                    { 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9 }
            },
            // S3
            {
                    { 10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8 },
                    { 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1 },
                    { 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7 },
                    { 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12 }
            },
            // S4
            {
                    { 7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15 },
                    { 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9 },
                    { 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4 },
                    { 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14 }
            },
            // S5
            {
                    { 2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9 },
                    { 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6 },
                    { 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14 },
                    { 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3 }
            },
            // S6
            {
                    { 12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11 },
                    { 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8 },
                    { 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6 },
                    { 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13 }
            },
            // S7
            {
                    { 4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1 },
                    { 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6 },
                    { 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2 },
                    { 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12 }
            },
            // S8
            {
                    { 13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7 },
                    { 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2 },
                    { 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8 },
                    { 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11 }
            }
    };

    // DES P盒置换表
    private static final int[] P = {
            16, 7, 20, 21, 29, 12, 28, 17,
            1, 15, 23, 26, 5, 18, 31, 10,
            2, 8, 24, 14, 32, 27, 3, 9,
            19, 13, 30, 6, 22, 11, 4, 25
    };

    // DES 密钥扩展置换表 (PC1)
    private static final int[] PC1 = {
            57, 49, 41, 33, 25, 17, 9,
            1, 58, 50, 42, 34, 26, 18,
            10, 2, 59, 51, 43, 35, 27,
            19, 11, 3, 60, 52, 44, 36,
            63, 55, 47, 39, 31, 23, 15,
            7, 62, 54, 46, 38, 30, 22,
            14, 6, 61, 53, 45, 37, 29,
            21, 13, 5, 28, 20, 12, 4
    };

    // DES 轮密钥置换表 (PC2)
    private static final int[] PC2 = {
            14, 17, 11, 24, 1, 5,
            3, 28, 15, 6, 21, 10,
            23, 19, 12, 4, 26, 8,
            16, 7, 27, 20, 13, 2,
            41, 52, 31, 37, 47, 55,
            30, 40, 51, 45, 33, 48,
            44, 49, 39, 56, 34, 53,
            46, 42, 50, 36, 29, 32
    };

    // 循环左移位数
    private static final int[] SHIFTS = { 1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1 };

    public static void main(String[] args) throws Exception {
        // 1. 生成标准 DES 密钥（8 字节，兼容其他工具）
        KeyGenerator keyGen = KeyGenerator.getInstance("DES");
        keyGen.init(56);
        SecretKey secretKey = keyGen.generateKey();
        byte[] keyBytes = secretKey.getEncoded();
        System.out.println("DES 密钥（Base64）: " + Base64.getEncoder().encodeToString(keyBytes));

        // 2. 生成标准 IV（8 字节，CBC 模式必需）
        byte[] ivBytes = new byte[8];
        new SecureRandom().nextBytes(ivBytes);
        System.out.println("初始向量 IV（Base64）: " + Base64.getEncoder().encodeToString(ivBytes));

        // 3. 输入明文
        Scanner sc = new Scanner(System.in);
        System.out.println("请输入原始明文: ");
        String plaintext = sc.nextLine();
        sc.close();

        // 4. 手动加密核心流程（不调用 Cipher）
        byte[] plaintextBytes = plaintext.getBytes(StandardCharsets.UTF_8);
        byte[] paddedPlaintext = addPKCS5Padding(plaintextBytes, 8); // PKCS5 填充
        byte[] ciphertextBytes = cbcEncrypt(paddedPlaintext, keyBytes, ivBytes); // CBC 模式加密

        // 5. 输出最终密文（Base64 格式，兼容其他工具）
        String ciphertext = Base64.getEncoder().encodeToString(ciphertextBytes);
        System.out.println("加密后密文（Base64）: " + ciphertext);

        // 6. 改为手动解密（替换原标准库解密）
        System.out.println("手动解密后明文: " + manualDecrypt(ciphertext, keyBytes, ivBytes));
    }

    /**
     * 手动实现 PKCS5 填充
     */
    public static byte[] addPKCS5Padding(byte[] data, int blockSize) {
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

    /**
     * 手动实现 CBC 模式加密
     */
    public static byte[] cbcEncrypt(byte[] paddedPlaintext, byte[] keyBytes, byte[] ivBytes) {
        int blockSize = 8;
        byte[] ciphertextBytes = new byte[paddedPlaintext.length];
        byte[] previousBlock = ivBytes.clone(); // 初始为 IV

        // 生成 16 个轮密钥
        long key = bytesToLong(keyBytes);
        long[] roundKeys = generateRoundKeys(key);

        for (int i = 0; i < paddedPlaintext.length; i += blockSize) {
            // 1. 提取当前明文分组
            byte[] currentPlaintextBlock = new byte[blockSize];
            System.arraycopy(paddedPlaintext, i, currentPlaintextBlock, 0, blockSize);

            // 2. 与前一个密文分组异或（CBC 核心）
            byte[] xorResult = xorBytes(currentPlaintextBlock, previousBlock);

            // 3. 单块 DES 加密（手动实现）
            byte[] currentCiphertextBlock = desBlockEncrypt(xorResult, roundKeys);

            // 4. 保存当前密文分组
            System.arraycopy(currentCiphertextBlock, 0, ciphertextBytes, i, blockSize);
            previousBlock = currentCiphertextBlock;
        }
        return ciphertextBytes;
    }

    /**
     * 手动实现单块 DES 加密（Feistel 网络）
     */
    public static byte[] desBlockEncrypt(byte[] block, long[] roundKeys) {
        // 1. 初始置换 (IP)
        long blockLong = bytesToLong(block);
        long ipResult = permute(blockLong, IP, 64);

        // 2. 拆分左右半部分（32 位 each）
        long left = (ipResult >> 32) & 0xFFFFFFFFL;
        long right = ipResult & 0xFFFFFFFFL;

        // 3. 16 轮 Feistel 变换
        for (int i = 0; i < 16; i++) {
            long tempRight = right;
            // 扩展置换 E（32位 → 48位）
            long expandedRight = permute(right, E, 32);
            // 与轮密钥异或
            long xorWithKey = expandedRight ^ roundKeys[i];
            // S盒替换（48位 → 32位）
            long sBoxResult = sBoxSubstitution(xorWithKey);
            // P盒置换
            long pResult = permute(sBoxResult, P, 32);
            // 左右交换
            right = left ^ pResult;
            left = tempRight;
        }

        // 4. 合并左右半部分（注意：最后一轮不交换，这里交换回来）
        long combined = (right << 32) | left;

        // 5. 最终置换 (FP)
        long fpResult = permute(combined, FP, 64);

        // 6. 转换为字节数组
        return longToBytes(fpResult);
    }

    /**
     * 生成 16 个轮密钥
     */
    public static long[] generateRoundKeys(long key) {
        // 1. 密钥置换 PC1（64位 → 56位）
        long pc1Result = permute(key, PC1, 64);

        // 2. 拆分左右半部分（28位 each）
        long leftKey = (pc1Result >> 28) & 0xFFFFFFFL;
        long rightKey = pc1Result & 0xFFFFFFFL;

        long[] roundKeys = new long[16];

        // 3. 16 轮循环左移 + PC2 置换
        for (int i = 0; i < 16; i++) {
            // 循环左移
            leftKey = rotateLeft(leftKey, SHIFTS[i], 28);
            rightKey = rotateLeft(rightKey, SHIFTS[i], 28);

            // 合并左右半部分（56位）
            long combinedKey = (leftKey << 28) | rightKey;

            // 密钥置换 PC2（56位 → 48位）
            roundKeys[i] = permute(combinedKey, PC2, 56);
        }

        return roundKeys;
    }

    /**
     * S盒替换
     */
    private static long sBoxSubstitution(long input) {
        long result = 0;
        for (int i = 0; i < 8; i++) {
            // 提取 6 位一组
            long sixBits = (input >> (42 - i * 6)) & 0x3FL;
            // 计算行（第1位和第6位）
            int row = ((int) ((sixBits >> 5) & 0x1L)) << 1 | (int) (sixBits & 0x1L);
            // 计算列（中间 4 位）
            int col = (int) ((sixBits >> 1) & 0xFL);
            // 从 S盒 获取 4 位结果
            int sBoxValue = S_BOXES[i][row][col];
            // 拼接结果
            result = (result << 4) | sBoxValue;
        }
        return result;
    }

    /**
     * 通用置换函数
     */
    private static long permute(long input, int[] permutationTable, int inputLength) {
        long result = 0;
        for (int i = 0; i < permutationTable.length; i++) {
            int bitPosition = inputLength - permutationTable[i];
            long bit = (input >> bitPosition) & 0x1L;
            result = (result << 1) | bit;
        }
        return result;
    }

    /**
     * 循环左移
     */
    private static long rotateLeft(long value, int shift, int bitLength) {
        long mask = (1L << bitLength) - 1;
        value &= mask;
        return ((value << shift) | (value >> (bitLength - shift))) & mask;
    }

    /**
     * 字节数组异或
     */
    public static byte[] xorBytes(byte[] a, byte[] b) {
        if (a.length != b.length)
            throw new IllegalArgumentException("数组长度不一致");
        byte[] result = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            result[i] = (byte) (a[i] ^ b[i]);
        }
        return result;
    }

    /**
     * 字节数组转长整型（8 字节）
     */
    public static long bytesToLong(byte[] bytes) {
        if (bytes.length != 8)
            throw new IllegalArgumentException("字节数组必须是 8 字节");
        long result = 0;
        for (byte b : bytes) {
            result = (result << 8) | (b & 0xFFL);
        }
        return result;
    }

    /**
     * 长整型转字节数组（8 字节）
     */
    public static byte[] longToBytes(long value) {
        byte[] bytes = new byte[8];
        for (int i = 7; i >= 0; i--) {
            bytes[i] = (byte) (value & 0xFFL);
            value >>= 8;
        }
        return bytes;
    }

    // ==================== 新增的手动解密相关方法 ====================

    /**
     * 手动解密入口：Base64解码 → CBC解密 → 去除PKCS5填充 → 转字符串
     */
    public static String manualDecrypt(String ciphertextBase64, byte[] keyBytes, byte[] ivBytes) {
        try {
            // 1. Base64解码密文
            byte[] ciphertextBytes = Base64.getDecoder().decode(ciphertextBase64);
            // 2. CBC模式解密（手动实现）
            byte[] decryptedPaddedBytes = cbcDecrypt(ciphertextBytes, keyBytes, ivBytes);
            // 3. 去除PKCS5填充（手动实现）
            byte[] decryptedBytes = removePKCS5Padding(decryptedPaddedBytes);
            // 4. 字节数组转字符串
            return new String(decryptedBytes, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            System.err.println("解密失败：" + e.getMessage());
            return null;
        }
    }

    /**
     * 手动实现 CBC 模式解密
     */
    public static byte[] cbcDecrypt(byte[] ciphertextBytes, byte[] keyBytes, byte[] ivBytes) {
        int blockSize = 8;
        if (ciphertextBytes.length % blockSize != 0) {
            throw new IllegalArgumentException("密文长度不是8的整数倍，不符合DES-CBC要求");
        }

        byte[] plaintextBytes = new byte[ciphertextBytes.length];
        byte[] previousBlock = ivBytes.clone(); // 初始为IV，后续为前一个密文分组

        // 生成轮密钥（与加密共用同一方法）
        long key = bytesToLong(keyBytes);
        long[] roundKeys = generateRoundKeys(key);

        for (int i = 0; i < ciphertextBytes.length; i += blockSize) {
            // 1. 提取当前密文分组
            byte[] currentCiphertextBlock = new byte[blockSize];
            System.arraycopy(ciphertextBytes, i, currentCiphertextBlock, 0, blockSize);

            // 2. 单块DES解密（核心：轮密钥反向使用）
            byte[] desDecryptedBlock = desBlockDecrypt(currentCiphertextBlock, roundKeys);

            // 3. 与前一个密文分组（或IV）异或，得到明文分组（CBC解密核心逻辑）
            byte[] currentPlaintextBlock = xorBytes(desDecryptedBlock, previousBlock);

            // 4. 保存明文分组
            System.arraycopy(currentPlaintextBlock, 0, plaintextBytes, i, blockSize);

            // 5. 更新前一个分组为当前密文分组（供下一轮使用）
            previousBlock = currentCiphertextBlock.clone();
        }

        return plaintextBytes;
    }

    /**
     * 手动实现单块 DES 解密（Feistel网络反向操作：轮密钥反向）
     */
    public static byte[] desBlockDecrypt(byte[] block, long[] roundKeys) {
        // 1. 初始置换（与加密完全相同）
        long blockLong = bytesToLong(block);
        long ipResult = permute(blockLong, IP, 64);

        // 2. 拆分左右半部分（32位each，与加密相同）
        long left = (ipResult >> 32) & 0xFFFFFFFFL;
        long right = ipResult & 0xFFFFFFFFL;

        // 3. 16轮Feistel变换（核心区别：轮密钥从最后一个开始反向使用）
        for (int i = 15; i >= 0; i--) {
            long tempRight = right;
            // 扩展置换E（与加密相同）
            long expandedRight = permute(right, E, 32);
            // 与当前轮密钥异或（轮密钥索引从15→0）
            long xorWithKey = expandedRight ^ roundKeys[i];
            // S盒替换（与加密相同）
            long sBoxResult = sBoxSubstitution(xorWithKey);
            // P盒置换（与加密相同）
            long pResult = permute(sBoxResult, P, 32);
            // 左右交换（与加密相同）
            right = left ^ pResult;
            left = tempRight;
        }

        // 4. 合并左右半部分（注意：最后一轮不交换，与加密相同）
        long combined = (right << 32) | left;

        // 5. 最终置换（与加密完全相同）
        long fpResult = permute(combined, FP, 64);

        // 6. 转换为字节数组（与加密相同）
        return longToBytes(fpResult);
    }

    /**
     * 手动去除 PKCS5 填充（与加密的addPKCS5Padding对应）
     */
    public static byte[] removePKCS5Padding(byte[] paddedData) {
        if (paddedData.length == 0) {
            throw new IllegalArgumentException("带填充的数据为空，无法去除填充");
        }

        // 1. PKCS5填充规则：最后一个字节的值 = 填充长度
        int paddingLength = paddedData[paddedData.length - 1] & 0xFF;

        // 2. 验证填充合法性（防止篡改或无效数据）
        if (paddingLength == 0 || paddingLength > paddedData.length) {
            throw new IllegalArgumentException("无效的PKCS5填充长度：" + paddingLength);
        }
        for (int i = paddedData.length - paddingLength; i < paddedData.length; i++) {
            if (paddedData[i] != paddingLength) {
                throw new IllegalArgumentException("PKCS5填充字节不一致，数据可能被篡改");
            }
        }

        // 3. 截取原始数据（去除填充部分）
        byte[] originalData = new byte[paddedData.length - paddingLength];
        System.arraycopy(paddedData, 0, originalData, 0, originalData.length);

        return originalData;
    }
}