import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

public class MD5_tool extends JFrame {
    // MD5Tool 实例
    private final MD5Tool md5Calculator = new MD5Tool();

    // GUI组件
    private JTextArea inputTextArea;
    private JTextField md5ResultField;
    private JTextField standardMd5Field;
    private JLabel statusLabel;
    private JButton calculateBtn;
    private JButton selectFileBtn;
    private JButton selectMultipleFilesBtn;
    private JButton clearBtn;
    private JButton verifyBtn;
    private JButton copyCustomBtn;
    private JButton copyStandardBtn;
    private JButton saveResultBtn;

    public MD5_tool() {
        setTitle("MD5 哈希计算工具（最终一致版）");
        setSize(950, 700);
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setLocationRelativeTo(null);
        setResizable(false);
        setLayout(new BorderLayout());

        initComponents();
        bindEvents();
    }

    private void initComponents() {
        JPanel mainPanel = new JPanel();
        mainPanel.setLayout(new BoxLayout(mainPanel, BoxLayout.Y_AXIS));
        mainPanel.setBorder(new EmptyBorder(20, 20, 20, 20));
        mainPanel.setBackground(Color.WHITE);
        this.setContentPane(mainPanel);

        // 标题
        JLabel titleLabel = new JLabel("MD5 32位哈希值计算器");
        titleLabel.setFont(new Font("微软雅黑", Font.BOLD, 24));
        titleLabel.setForeground(Color.BLACK);
        titleLabel.setAlignmentX(Component.CENTER_ALIGNMENT);
        mainPanel.add(titleLabel);
        mainPanel.add(Box.createVerticalStrut(20));

        // 输入区域
        JPanel inputPanel = new JPanel();
        inputPanel.setLayout(new BoxLayout(inputPanel, BoxLayout.Y_AXIS));
        inputPanel.setBorder(BorderFactory.createTitledBorder(
                BorderFactory.createLineBorder(Color.LIGHT_GRAY),
                "输入内容（文本/单个文件/批量文件）",
                javax.swing.border.TitledBorder.LEFT,
                javax.swing.border.TitledBorder.TOP,
                new Font("微软雅黑", Font.PLAIN, 14),
                Color.BLACK));
        inputPanel.setPreferredSize(new Dimension(900, 300));

        inputTextArea = new JTextArea();
        inputTextArea.setFont(new Font("微软雅黑", Font.PLAIN, 14));
        inputTextArea.setForeground(Color.BLACK);
        inputTextArea.setLineWrap(true);
        inputTextArea.setWrapStyleWord(true);
        JScrollPane inputScroll = new JScrollPane(inputTextArea);
        inputScroll.setPreferredSize(new Dimension(880, 220));
        inputScroll.setBorder(BorderFactory.createLineBorder(Color.LIGHT_GRAY));
        inputPanel.add(inputScroll);
        inputPanel.add(Box.createVerticalStrut(10));

        // 按钮面板
        JPanel btnPanel = new JPanel();
        btnPanel.setLayout(new FlowLayout(FlowLayout.LEFT, 10, 5));
        selectFileBtn = createButton("选择单个文件", new Color(22, 122, 198));
        selectMultipleFilesBtn = createButton("批量选择文件", new Color(22, 122, 198));
        calculateBtn = createButton("计算 MD5", new Color(28, 184, 65));
        clearBtn = createButton("清空内容", new Color(237, 100, 38));
        verifyBtn = createButton("验证结果", new Color(153, 102, 255));
        copyCustomBtn = createButton("复制自定义MD5", new Color(66, 133, 244));
        copyStandardBtn = createButton("复制标准MD5", new Color(66, 133, 244));
        saveResultBtn = createButton("保存结果", new Color(219, 68, 55));

        btnPanel.add(selectFileBtn);
        btnPanel.add(selectMultipleFilesBtn);
        btnPanel.add(calculateBtn);
        btnPanel.add(clearBtn);
        btnPanel.add(verifyBtn);
        btnPanel.add(copyCustomBtn);
        btnPanel.add(copyStandardBtn);
        btnPanel.add(saveResultBtn);
        inputPanel.add(btnPanel);
        mainPanel.add(inputPanel);
        mainPanel.add(Box.createVerticalStrut(20));

        // 结果区域
        JPanel resultPanel = new JPanel();
        resultPanel.setLayout(new GridLayout(2, 2, 15, 15));
        resultPanel.setBorder(BorderFactory.createTitledBorder(
                BorderFactory.createLineBorder(Color.LIGHT_GRAY),
                "计算结果",
                javax.swing.border.TitledBorder.LEFT,
                javax.swing.border.TitledBorder.TOP,
                new Font("微软雅黑", Font.PLAIN, 14),
                Color.BLACK));
        resultPanel.setPreferredSize(new Dimension(900, 120));

        JLabel md5Label = new JLabel("自定义算法 MD5：");
        md5Label.setFont(new Font("微软雅黑", Font.PLAIN, 14));
        md5Label.setForeground(Color.BLACK);
        md5ResultField = new JTextField();
        md5ResultField.setFont(new Font("Consolas", Font.PLAIN, 14));
        md5ResultField.setForeground(Color.BLACK);
        md5ResultField.setEditable(false);
        md5ResultField.setBorder(BorderFactory.createLineBorder(Color.LIGHT_GRAY));

        JLabel standardLabel = new JLabel("Java 标准库 MD5：");
        standardLabel.setFont(new Font("微软雅黑", Font.PLAIN, 14));
        standardLabel.setForeground(Color.BLACK);
        standardMd5Field = new JTextField();
        standardMd5Field.setFont(new Font("Consolas", Font.PLAIN, 14));
        standardMd5Field.setForeground(Color.BLACK);
        standardMd5Field.setEditable(false);
        standardMd5Field.setBorder(BorderFactory.createLineBorder(Color.LIGHT_GRAY));

        resultPanel.add(md5Label);
        resultPanel.add(md5ResultField);
        resultPanel.add(standardLabel);
        resultPanel.add(standardMd5Field);
        mainPanel.add(resultPanel);
        mainPanel.add(Box.createVerticalStrut(15));

        // 状态标签
        statusLabel = new JLabel("就绪：请输入文本或选择文件计算MD5");
        statusLabel.setFont(new Font("微软雅黑", Font.PLAIN, 12));
        statusLabel.setForeground(Color.BLACK);
        mainPanel.add(statusLabel);
    }

    private JButton createButton(String text, Color bgColor) {
        JButton btn = new JButton(text);
        btn.setFont(new Font("微软雅黑", Font.BOLD, 13));
        btn.setBackground(bgColor);
        btn.setForeground(Color.WHITE);
        btn.setBorderPainted(false);
        btn.setFocusPainted(false);
        btn.setPreferredSize(new Dimension(120, 35));
        btn.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseEntered(MouseEvent e) {
                btn.setBackground(bgColor.darker());
            }

            @Override
            public void mouseExited(MouseEvent e) {
                btn.setBackground(bgColor);
            }
        });
        return btn;
    }

    private void bindEvents() {
        // 选择单个文件
        selectFileBtn.addActionListener(e -> {
            JFileChooser chooser = new JFileChooser();
            chooser.setFileFilter(new FileNameExtensionFilter("所有文件", "*.*"));
            int res = chooser.showOpenDialog(this);
            if (res == JFileChooser.APPROVE_OPTION) {
                inputTextArea.setText(chooser.getSelectedFile().getAbsolutePath());
                statusLabel.setText("已选择文件：" + chooser.getSelectedFile().getName());
                clearResultFields();
            }
        });

        // 批量选择文件
        selectMultipleFilesBtn.addActionListener(e -> {
            JFileChooser chooser = new JFileChooser();
            chooser.setFileFilter(new FileNameExtensionFilter("所有文件", "*.*"));
            chooser.setMultiSelectionEnabled(true);
            int res = chooser.showOpenDialog(this);
            if (res == JFileChooser.APPROVE_OPTION) {
                StringBuilder paths = new StringBuilder();
                for (File f : chooser.getSelectedFiles()) {
                    paths.append(f.getAbsolutePath()).append("\n");
                }
                inputTextArea.setText(paths.toString().trim());
                statusLabel.setText("已选择 " + chooser.getSelectedFiles().length + " 个文件");
                clearResultFields();
            }
        });

        // 计算MD5
        calculateBtn.addActionListener(e -> new Thread(() -> {
            String input = inputTextArea.getText().trim();
            if (input.isEmpty()) {
                showMsg("警告", "请输入文本或选择文件！", JOptionPane.WARNING_MESSAGE);
                return;
            }

            updateUI(() -> {
                statusLabel.setText("正在计算...");
                calculateBtn.setEnabled(false);
                clearResultFields();
            });

            try {
                String result = "";
                String[] lines = input.split("\\r?\\n");
                // 批量文件处理
                if (lines.length > 1) {
                    AtomicInteger success = new AtomicInteger(0);
                    StringBuilder batchRes = new StringBuilder();
                    for (String line : lines) {
                        File f = new File(line.trim());
                        if (f.exists()) {
                            // MD5Tool 无直接文件计算方法，通过文件流适配
                            try (FileInputStream fis = new FileInputStream(f)) {
                                String fileMd5 = md5Calculator.calculateMD5(fis);
                                batchRes.append(f.getName()).append(" -> ").append(fileMd5).append("\n");
                                success.incrementAndGet();
                            }
                        }
                    }
                    result = batchRes.toString().trim();
                    updateUI(() -> standardMd5Field.setText("成功处理：" + success.get() + " 个文件（批量不验证）"));
                }
                // 单个文件或文本
                else {
                    File f = new File(input);
                    if (f.exists()) {
                        // 文件：通过文件流计算
                        try (FileInputStream fis = new FileInputStream(f)) {
                            result = md5Calculator.calculateMD5(fis);
                        }
                    } else {
                        // 文本：固定 UTF-8 编码，与标准库一致
                        result = md5Calculator.calculateMD5(input.getBytes(StandardCharsets.UTF_8));
                    }
                }

                String finalResult = result;
                updateUI(() -> {
                    md5ResultField.setText(finalResult);
                    statusLabel.setText("计算完成！");
                    calculateBtn.setEnabled(true);
                });

            } catch (Exception ex) {
                updateUI(() -> {
                    showMsg("错误", "计算失败：" + ex.getMessage(), JOptionPane.ERROR_MESSAGE);
                    statusLabel.setText("计算失败：" + ex.getMessage());
                    calculateBtn.setEnabled(true);
                });
            }
        }).start());

        // 验证结果
        verifyBtn.addActionListener(e -> new Thread(() -> {
            String customMd5 = md5ResultField.getText().trim();
            String input = inputTextArea.getText().trim();
            String[] lines = input.split("\\r?\\n");

            // 批量处理不支持验证
            if (customMd5.isEmpty() || lines.length > 1) {
                showMsg("警告", "仅支持单个文本/文件的结果验证！", JOptionPane.WARNING_MESSAGE);
                return;
            }

            updateUI(() -> {
                statusLabel.setText("正在验证...");
                verifyBtn.setEnabled(false);
            });

            try {
                String standardMd5;
                File f = new File(input);
                if (f.exists()) {
                    // 标准库文件 MD5 计算
                    standardMd5 = MD5Tool.getStandardMD5(f);
                } else {
                    // 文本：固定 UTF-8 编码
                    standardMd5 = MD5Tool.getStandardMD5(input.getBytes(StandardCharsets.UTF_8));
                }

                String finalStandardMd5 = standardMd5;
                updateUI(() -> {
                    standardMd5Field.setText(finalStandardMd5);
                    // 忽略大小写，避免手动输入误差
                    if (customMd5.equalsIgnoreCase(finalStandardMd5)) {
                        showMsg("成功", "验证通过！结果一致", JOptionPane.INFORMATION_MESSAGE);
                        statusLabel.setText("验证成功：结果一致");
                    } else {
                        showMsg("失败", "验证失败！结果不一致\n自定义：" + customMd5 + "\n标准库：" + finalStandardMd5,
                                JOptionPane.ERROR_MESSAGE);
                        statusLabel.setText("验证失败：结果不一致");
                    }
                    verifyBtn.setEnabled(true);
                });

            } catch (Exception ex) {
                updateUI(() -> {
                    showMsg("错误", "验证失败：" + ex.getMessage(), JOptionPane.ERROR_MESSAGE);
                    statusLabel.setText("验证失败：" + ex.getMessage());
                    verifyBtn.setEnabled(true);
                });
            }
        }).start());

        // 复制功能
        copyCustomBtn.addActionListener(e -> {
            String text = md5ResultField.getText().trim();
            if (text.isEmpty()) {
                showMsg("提示", "无结果可复制！", JOptionPane.INFORMATION_MESSAGE);
                return;
            }
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
            statusLabel.setText("已复制自定义MD5到剪贴板");
        });

        copyStandardBtn.addActionListener(e -> {
            String text = standardMd5Field.getText().trim();
            if (text.isEmpty() || text.startsWith("成功处理")) {
                showMsg("提示", "无标准MD5结果可复制！", JOptionPane.INFORMATION_MESSAGE);
                return;
            }
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
            statusLabel.setText("已复制标准MD5到剪贴板");
        });

        // 保存结果
        saveResultBtn.addActionListener(e -> {
            String custom = md5ResultField.getText().trim();
            String standard = standardMd5Field.getText().trim();
            if (custom.isEmpty()) {
                showMsg("提示", "无结果可保存！", JOptionPane.INFORMATION_MESSAGE);
                return;
            }

            JFileChooser chooser = new JFileChooser();
            chooser.setFileFilter(new FileNameExtensionFilter("文本文件", "txt"));
            chooser.setSelectedFile(new File("MD5结果.txt"));
            int res = chooser.showSaveDialog(this);
            if (res != JFileChooser.APPROVE_OPTION)
                return;

            File saveFile = chooser.getSelectedFile();
            if (!saveFile.getName().endsWith(".txt")) {
                saveFile = new File(saveFile.getParent(), saveFile.getName() + ".txt");
            }

            // 用 OutputStreamWriter 指定 UTF-8 编码
            try (BufferedWriter writer = new BufferedWriter(
                    new OutputStreamWriter(new FileOutputStream(saveFile), StandardCharsets.UTF_8))) {
                writer.write("MD5计算结果 - " + new java.util.Date() + "\n");
                writer.write(getRepeatedChar('=', 50) + "\n");
                writer.write("输入内容：\n" + inputTextArea.getText().trim() + "\n");
                writer.write(getRepeatedChar('=', 50) + "\n");
                writer.write("自定义算法MD5:\n" + custom + "\n");
                if (!standard.isEmpty() && !standard.startsWith("成功处理")) {
                    writer.write("Java标准库MD5:\n" + standard + "\n");
                    writer.write("验证结果: " + (custom.equalsIgnoreCase(standard) ? "一致" : "不一致") + "\n");
                }

                showMsg("成功", "结果已保存到：" + saveFile.getAbsolutePath(), JOptionPane.INFORMATION_MESSAGE);
                statusLabel.setText("已保存结果到：" + saveFile.getName());
            } catch (Exception ex) {
                showMsg("错误", "保存失败：" + ex.getMessage(), JOptionPane.ERROR_MESSAGE);
                statusLabel.setText("保存失败：" + ex.getMessage());
            }
        });

        // 清空功能
        clearBtn.addActionListener(e -> {
            inputTextArea.setText("");
            clearResultFields();
            statusLabel.setText("就绪：请输入文本或选择文件计算MD5");
        });
    }

    // 工具方法
    private void clearResultFields() {
        md5ResultField.setText("");
        standardMd5Field.setText("");
    }

    private void updateUI(Runnable runnable) {
        if (SwingUtilities.isEventDispatchThread()) {
            runnable.run();
        } else {
            SwingUtilities.invokeLater(runnable);
        }
    }

    private void showMsg(String title, String msg, int type) {
        updateUI(() -> JOptionPane.showMessageDialog(this, msg, title, type));
    }

    private String getRepeatedChar(char c, int times) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < times; i++) {
            sb.append(c);
        }
        return sb.toString();
    }

    /**
     * 整合后的 MD5Tool
     */
    static class MD5Tool {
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
         * 标准库文件 MD5 计算（用于 GUI 验证功能）
         */
        public static String getStandardMD5(File file) {
            try (FileInputStream fis = new FileInputStream(file)) {
                java.security.MessageDigest md = java.security.MessageDigest.getInstance("MD5");
                byte[] buffer = new byte[8192];
                int len;
                while ((len = fis.read(buffer)) != -1) {
                    md.update(buffer, 0, len);
                }
                return bytesToHex(md.digest());
            } catch (Exception e) {
                throw new RuntimeException("文件标准MD5计算失败: " + e.getMessage());
            }
        }

        /**
         * 标准库字节数组 MD5 计算（用于 GUI 文本验证）
         */
        public static String getStandardMD5(byte[] data) {
            try {
                java.security.MessageDigest md = java.security.MessageDigest.getInstance("MD5");
                byte[] digest = md.digest(data);
                return bytesToHex(digest);
            } catch (java.security.NoSuchAlgorithmException e) {
                throw new RuntimeException("标准库 MD5 计算失败: " + e.getMessage());
            }
        }

        /**
         * 标准库字符串 MD5 计算
         */
        public static String getStandardMD5(String input) {
            return getStandardMD5(input.getBytes(StandardCharsets.UTF_8));
        }

        /**
         * 字节数组转 16 进制（标准库用）
         */
        private static String bytesToHex(byte[] bytes) {
            StringBuilder hex = new StringBuilder();
            for (byte b : bytes) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        }
    }

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getCrossPlatformLookAndFeelClassName());
        } catch (Exception e) {
            e.printStackTrace();
        }
        SwingUtilities.invokeLater(() -> new MD5_tool().setVisible(true));
    }
}