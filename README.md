# crypto-labs

密码学课程实验合集（Java，仅用标准库）：手写 DES、RSA、MD5，以及组合三者的本地文件加密工具。

> **教学实现警告**：本仓库所有代码仅用于演示算法原理，无任何安全性保证，**禁止用于生产环境**。
> DES（56 位密钥）与 MD5（已可构造碰撞）均已被密码分析攻破；RSA 部分使用 PKCS#1 v1.5 填充，存在 Bleichenbacher 类攻击面。

## 目录结构

| 目录 | 算法 | 说明 |
|---|---|---|
| `des/` | DES / CBC + PKCS#5 | 手写 FIPS 46-3 全套置换表、S 盒与 16 轮 Feistel 网络；Swing GUI 内置 `javax.crypto` 标准库实时对照验证 |
| `rsa/` | RSA | 基于 `BigInteger.modPow` 原语，手写 PKCS#1 v1.5 填充与 CRT 加速解密；GUI 支持手动编辑密钥参数，应用前校验 n=p·q、e·d≡1 (mod φ(n))、dP/dQ/CRT 系数一致性 |
| `md5/` | MD5 | 手写四轮函数（F/G/H/I）与 RFC 1321 补位；Swing GUI 内置 `java.security.MessageDigest` 对照验证，支持文本/单文件/批量文件 |
| `secure-file-transfer/` | 三合一 | DES-CBC 加密文件内容 + RSA 加密会话密钥 + MD5 完整性校验 |

**关于 secure-file-transfer 的如实说明**：该模块**没有任何网络传输功能**，本质是本地文件加解密；其中 RSA 部分调用 `javax.crypto`（非手写），DES 与 MD5 为手写实现。

## 编译与运行

需要 JDK 8+。在仓库根目录执行：

```bat
:: DES GUI
javac -encoding UTF-8 -d out des\DESn.java && java -cp out DESn

:: RSA GUI
javac -encoding UTF-8 -d out rsa\RSA_tool.java && java -cp out RSA_tool

:: MD5 GUI
javac -encoding UTF-8 -d out md5\MD5_tool.java && java -cp out MD5_tool

:: 三合一工具 GUI（含命令行版 DESn 演示：java -cp out securefiletransfer.DESn）
javac -encoding UTF-8 -d out secure-file-transfer\*.java && java -cp out securefiletransfer.SecureFileTransfer
```

三合一工具运行时会在当前目录创建 `SecureFileData\`，存放 RSA 密钥对、加密产物与操作日志。该目录已加入 `.gitignore`——**私钥与日志永远不要提交进版本库**。操作日志不记录任何密钥材料。

## 实现说明

- 所有文本编解码统一为 UTF-8（原实现用平台默认字符集，跨平台哈希/明文不一致）。
- MD5 补位对空输入、64 字节整数倍长度、末块 ≥56 字节等边界情况均正确追加填充块与长度字段（原实现在这些边界下结果错误）。
- `des/DESn.java`（GUI 版）与 `secure-file-transfer/DESn.java`（命令行库版）核心算法相同，两个模块各自独立可编译，未抽取共享包。
