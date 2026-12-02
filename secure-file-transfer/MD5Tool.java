package securefiletransfer;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Scanner;

public class MD5Tool {
    // MD5 初始化向量（A, B, C, D），固定初始值
    private static final int A = 0x67452301;
    private static final int B = 0xEFCDAB89;
    private static final int C = 0x98BADCFE;
    private static final int D = 0x10325476;

    // MD5 轮函数常量表（T[1..64]），由 sin(i) 计算得到的固定值
    private static final int[] T = new int[64];

    static {
        // 初始化常量表 T
        for (int i = 0; i < 64; i++) {
            T[i] = (int) (long) (Math.abs(Math.sin(i + 1)) * 4294967296.0);
        }
    }

    /**
     * 核心方法：计算输入字符串的 MD5 哈希值（32 位十六进制）
     * 
     * @param input 待计算的字符串
     * @return 32 位小写十六进制 MD5 哈希值
     */
    public String calculateMD5(String input) {
        // 固定 UTF-8，跨平台结果一致（原为平台默认字符集）
        byte[] inputBytes = input.getBytes(StandardCharsets.UTF_8);
        return calculateMD5(inputBytes);
    }

    /**
     * 重载方法：计算字节数组的 MD5 哈希值
     * 
     * @param inputBytes 待计算的字节数组
     * @return 32 位小写十六进制 MD5 哈希值
     */
    public String calculateMD5(byte[] inputBytes) {
        try {
            return calculateMD5(new ByteArrayInputStream(inputBytes));
        } catch (IOException e) {
            throw new RuntimeException("MD5 计算失败：" + e.getMessage());
        }
    }

    /**
     * 底层方法：从输入流读取数据并计算 MD5（支持大文件）
     * 
     * @param inputStream 待计算的输入流
     * @return 32 位小写十六进制 MD5 哈希值
     * @throws IOException 流读取异常
     */
    public String calculateMD5(InputStream inputStream) throws IOException {
        // 初始化 MD5 寄存器
        int a = A;
        int b = B;
        int c = C;
        int d = D;

        byte[] buffer = new byte[64]; // MD5 以 64 字节（512 位）为一个数据块
        long totalBytes = 0; // 记录输入总字节数（写入结尾块的长度字段）
        int buffered = 0; // 当前 buffer 中有效字节数
        int bytesRead;

        // 步骤 1：处理所有完整的 64 字节数据块（结尾不足一块的留给补位）
        while ((bytesRead = inputStream.read(buffer, buffered, 64 - buffered)) != -1) {
            totalBytes += bytesRead;
            buffered += bytesRead;
            if (buffered == 64) {
                int[] newABCD = processBlock(a, b, c, d, bytesToIntArray(buffer));
                a = newABCD[0];
                b = newABCD[1];
                c = newABCD[2];
                d = newABCD[3];
                buffered = 0;
            }
        }

        // 步骤 2：补位——0x80 后补 0x00；剩余空间不足 8 字节时多处理一块；末 8 字节存比特长度（小端序）。
        // 空输入与 64 整数倍长度也必须追加填充块（原实现在这两种情况下漏块，结果错误）
        buffer[buffered++] = (byte) 0x80;
        if (buffered > 56) {
            Arrays.fill(buffer, buffered, 64, (byte) 0);
            int[] newABCD = processBlock(a, b, c, d, bytesToIntArray(buffer));
            a = newABCD[0];
            b = newABCD[1];
            c = newABCD[2];
            d = newABCD[3];
            buffered = 0;
        }
        Arrays.fill(buffer, buffered, 56, (byte) 0);
        long bitLength = totalBytes * 8;
        for (int i = 0; i < 8; i++) {
            buffer[56 + i] = (byte) (bitLength >>> (8 * i));
        }
        int[] newABCD = processBlock(a, b, c, d, bytesToIntArray(buffer));
        a = newABCD[0];
        b = newABCD[1];
        c = newABCD[2];
        d = newABCD[3];

        // 步骤 3：将寄存器 A/B/C/D 拼接为 128 位哈希值，转换为 32 位十六进制
        return intToHex(a) + intToHex(b) + intToHex(c) + intToHex(d);
    }

    /**
     * 处理单个 512 位数据块（核心变换逻辑）
     * 
     * @param a     寄存器 A
     * @param b     寄存器 B
     * @param c     寄存器 C
     * @param d     寄存器 D
     * @param block 512 位数据块（转换为 16 个 32 位整数）
     * @return 处理后的新寄存器 [A, B, C, D]
     */
    private int[] processBlock(int a, int b, int c, int d, int[] block) {
        int aa = a, bb = b, cc = c, dd = d;

        // 第 1 轮：F 函数（F(x,y,z) = (x&y)|((~x)&z)）
        aa = round(aa, bb, cc, dd, block[0], 7, T[0]);
        dd = round(dd, aa, bb, cc, block[1], 12, T[1]);
        cc = round(cc, dd, aa, bb, block[2], 17, T[2]);
        bb = round(bb, cc, dd, aa, block[3], 22, T[3]);
        aa = round(aa, bb, cc, dd, block[4], 7, T[4]);
        dd = round(dd, aa, bb, cc, block[5], 12, T[5]);
        cc = round(cc, dd, aa, bb, block[6], 17, T[6]);
        bb = round(bb, cc, dd, aa, block[7], 22, T[7]);
        aa = round(aa, bb, cc, dd, block[8], 7, T[8]);
        dd = round(dd, aa, bb, cc, block[9], 12, T[9]);
        cc = round(cc, dd, aa, bb, block[10], 17, T[10]);
        bb = round(bb, cc, dd, aa, block[11], 22, T[11]);
        aa = round(aa, bb, cc, dd, block[12], 7, T[12]);
        dd = round(dd, aa, bb, cc, block[13], 12, T[13]);
        cc = round(cc, dd, aa, bb, block[14], 17, T[14]);
        bb = round(bb, cc, dd, aa, block[15], 22, T[15]);

        // 第 2 轮：G 函数（G(x,y,z) = (x&z)|(y&(~z))）
        aa = roundG(aa, bb, cc, dd, block[1], 5, T[16]);
        dd = roundG(dd, aa, bb, cc, block[6], 9, T[17]);
        cc = roundG(cc, dd, aa, bb, block[11], 14, T[18]);
        bb = roundG(bb, cc, dd, aa, block[0], 20, T[19]);
        aa = roundG(aa, bb, cc, dd, block[5], 5, T[20]);
        dd = roundG(dd, aa, bb, cc, block[10], 9, T[21]);
        cc = roundG(cc, dd, aa, bb, block[15], 14, T[22]);
        bb = roundG(bb, cc, dd, aa, block[4], 20, T[23]);
        aa = roundG(aa, bb, cc, dd, block[9], 5, T[24]);
        dd = roundG(dd, aa, bb, cc, block[14], 9, T[25]);
        cc = roundG(cc, dd, aa, bb, block[3], 14, T[26]);
        bb = roundG(bb, cc, dd, aa, block[8], 20, T[27]);
        aa = roundG(aa, bb, cc, dd, block[13], 5, T[28]);
        dd = roundG(dd, aa, bb, cc, block[2], 9, T[29]);
        cc = roundG(cc, dd, aa, bb, block[7], 14, T[30]);
        bb = roundG(bb, cc, dd, aa, block[12], 20, T[31]);

        // 第 3 轮：H 函数（H(x,y,z) = x^y^z）
        aa = roundH(aa, bb, cc, dd, block[5], 4, T[32]);
        dd = roundH(dd, aa, bb, cc, block[8], 11, T[33]);
        cc = roundH(cc, dd, aa, bb, block[11], 16, T[34]);
        bb = roundH(bb, cc, dd, aa, block[14], 23, T[35]);
        aa = roundH(aa, bb, cc, dd, block[1], 4, T[36]);
        dd = roundH(dd, aa, bb, cc, block[4], 11, T[37]);
        cc = roundH(cc, dd, aa, bb, block[7], 16, T[38]);
        bb = roundH(bb, cc, dd, aa, block[10], 23, T[39]);
        aa = roundH(aa, bb, cc, dd, block[13], 4, T[40]);
        dd = roundH(dd, aa, bb, cc, block[0], 11, T[41]);
        cc = roundH(cc, dd, aa, bb, block[3], 16, T[42]);
        bb = roundH(bb, cc, dd, aa, block[6], 23, T[43]);
        aa = roundH(aa, bb, cc, dd, block[9], 4, T[44]);
        dd = roundH(dd, aa, bb, cc, block[12], 11, T[45]);
        cc = roundH(cc, dd, aa, bb, block[15], 16, T[46]);
        bb = roundH(bb, cc, dd, aa, block[2], 23, T[47]);

        // 第 4 轮：I 函数（I(x,y,z) = y^(x|(~z))）
        aa = roundI(aa, bb, cc, dd, block[0], 6, T[48]);
        dd = roundI(dd, aa, bb, cc, block[7], 10, T[49]);
        cc = roundI(cc, dd, aa, bb, block[14], 15, T[50]);
        bb = roundI(bb, cc, dd, aa, block[5], 21, T[51]);
        aa = roundI(aa, bb, cc, dd, block[12], 6, T[52]);
        dd = roundI(dd, aa, bb, cc, block[3], 10, T[53]);
        cc = roundI(cc, dd, aa, bb, block[10], 15, T[54]);
        bb = roundI(bb, cc, dd, aa, block[1], 21, T[55]);
        aa = roundI(aa, bb, cc, dd, block[8], 6, T[56]);
        dd = roundI(dd, aa, bb, cc, block[15], 10, T[57]);
        cc = roundI(cc, dd, aa, bb, block[6], 15, T[58]);
        bb = roundI(bb, cc, dd, aa, block[13], 21, T[59]);
        aa = roundI(aa, bb, cc, dd, block[4], 6, T[60]);
        dd = roundI(dd, aa, bb, cc, block[11], 10, T[61]);
        cc = roundI(cc, dd, aa, bb, block[2], 15, T[62]);
        bb = roundI(bb, cc, dd, aa, block[9], 21, T[63]);

        // 累加本轮结果到寄存器
        a += aa;
        b += bb;
        c += cc;
        d += dd;

        return new int[] { a, b, c, d };
    }

    /**
     * 字节数组转 32 位整数数组（小端序：低字节在前）
     * 
     * @param bytes 64 字节数组
     * @return 16 个 32 位整数（对应 512 位数据块）
     */
    private int[] bytesToIntArray(byte[] bytes) {
        int[] ints = new int[16];
        for (int i = 0; i < 16; i++) {
            ints[i] = (bytes[4 * i] & 0xFF)
                    | ((bytes[4 * i + 1] & 0xFF) << 8)
                    | ((bytes[4 * i + 2] & 0xFF) << 16)
                    | ((bytes[4 * i + 3] & 0xFF) << 24);
        }
        return ints;
    }

    /**
     * 32 位整数转 8 位十六进制字符串（小端序）
     * 
     * @param num 32 位整数
     * @return 8 位小写十六进制字符串
     */
    private String intToHex(int num) {
        StringBuilder hex = new StringBuilder();
        for (int i = 0; i < 4; i++) {
            // 每次取低 8 位，转十六进制
            int byteValue = (num >>> (8 * i)) & 0xFF;
            hex.append(String.format("%02x", byteValue));
        }
        return hex.toString();
    }

    // 第 1 轮 F 函数的轮变换
    private int round(int a, int b, int c, int d, int x, int s, int t) {
        int f = (b & c) | ((~b) & d);
        return b + leftRotate(a + f + x + t, s);
    }

    // 第 2 轮 G 函数的轮变换
    private int roundG(int a, int b, int c, int d, int x, int s, int t) {
        int g = (b & d) | (c & (~d));
        return b + leftRotate(a + g + x + t, s);
    }

    // 第 3 轮 H 函数的轮变换
    private int roundH(int a, int b, int c, int d, int x, int s, int t) {
        int h = b ^ c ^ d;
        return b + leftRotate(a + h + x + t, s);
    }

    // 第 4 轮 I 函数的轮变换
    private int roundI(int a, int b, int c, int d, int x, int s, int t) {
        int i = c ^ (b | (~d));
        return b + leftRotate(a + i + x + t, s);
    }

    /**
     * 循环左移操作（32 位整数）
     * 
     * @param value 待移位的值
     * @param bits  移位位数
     * @return 移位后的值
     */
    private int leftRotate(int value, int bits) {
        return (value << bits) | (value >>> (32 - bits));
    }

    /**
     * 交互式主界面：支持输入字符串计算 MD5
     */
    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        MD5Tool md5Tool = new MD5Tool();
        System.out.println("=== MD5 哈希计算工具 ===");

        try {
            System.out.print("请输入要计算 MD5 的字符串: ");
            String input = scanner.nextLine();

            // 计算 MD5
            long start = System.currentTimeMillis();
            String md5Result = md5Tool.calculateMD5(input);
            long end = System.currentTimeMillis();

            // 输出结果
            System.out.println("\n计算完成！");
            System.out.println("输入内容: " + input);
            System.out.println("MD5 哈希值（32位小写）: " + md5Result);
            System.out.println("计算耗时: " + (end - start) + " ms");

            // 验证（可选：与 Java 标准库的 MD5 对比）
            String standardMd5 = getStandardMD5(input);
            System.out.println("\n--- 结果验证 ---");
            System.out.println("Java 标准库 MD5 结果: " + standardMd5);
            System.out.println("验证结果: " + (md5Result.equals(standardMd5) ? "一致（正确）" : "不一致（错误）"));

        } catch (Exception e) {
            System.err.println("操作失败: " + e.getMessage());
            e.printStackTrace();
        } finally {
            scanner.close();
        }
    }

    /**
     * 辅助方法：使用 Java 标准库计算 MD5（用于结果验证）
     * 
     * @param input 待计算的字符串
     * @return 32 位小写十六进制 MD5 哈希值
     */
    private static String getStandardMD5(String input) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("MD5");
            byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte b : digest) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new RuntimeException("标准库 MD5 计算失败: " + e.getMessage());
        }
    }
}