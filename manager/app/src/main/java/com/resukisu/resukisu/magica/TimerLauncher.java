package com.resukisu.resukisu.magica;

import android.util.Base64;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import javax.crypto.Cipher;

public final class TimerLauncher {
    private static final String TAG = "JailbreakLauncher";
    private static final int A_CNXN = 0x4e584e43;
    private static final int A_AUTH = 0x48545541;
    private static final int A_OPEN = 0x4e45504f;
    private static final int A_OKAY = 0x59414b4f;
    private static final int A_WRTE = 0x45545257;
    private static final int A_CLSE = 0x45534c43;
    private static final int AUTH_TOKEN = 1;
    private static final int AUTH_SIGNATURE = 2;
    private static final int ADB_VERSION = 0x01000001;
    private static final int MAX_PAYLOAD = 4096;
    private static final long SHELL_TIMEOUT_MS = 600000L;
    private static final String PARKED_MARKER = "safe to close this terminal now";

    private static final byte[] SHA1_PREFIX = new byte[] {
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02,
        0x1a, 0x05, 0x00, 0x04, 0x14
    };
    private static final byte[] SHA256_PREFIX = new byte[] {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, (byte) 0x86, 0x48,
        0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
    };

    private TimerLauncher() {}

    public static int runMiniAdbShell(
        int port,
        String keyPath,
        String command,
        String logPath
    ) {
        FileOutputStream log;
        try {
            log = new FileOutputStream(logPath, false);
        } catch (IOException e) {
            Log.e(TAG, "open log failed", e);
            return -2;
        }
        try {
            return run(port, keyPath, command, log);
        } catch (Throwable e) {
            Log.e(TAG, "adb failed", e);
            writeLog(log, "[launcher] " + e.getClass().getSimpleName() + ": " +
                e.getMessage() + "\n");
            return -1;
        } finally {
            try {
                log.close();
            } catch (IOException ignored) {}
        }
    }

    private static int run(int port, String keyPath, String command,
                           FileOutputStream log) throws Exception {
        RSAPrivateKey key;
        try {
            key = loadPrivateKey(keyPath);
        } catch (Exception e) {
            writeLog(log, "[launcher] cannot load adbkey: " + e.getMessage() + "\n");
            return -1;
        }

        Socket socket = null;
        for (int attempt = 1; attempt <= 15; attempt++) {
            Socket candidate = new Socket();
            try {
                candidate.connect(new InetSocketAddress("127.0.0.1", port), 3000);
                socket = candidate;
                break;
            } catch (IOException e) {
                try {
                    candidate.close();
                } catch (IOException ignored) {}
                if (attempt == 1 || attempt % 5 == 0) {
                    writeLog(log, "[launcher] waiting for adbd TCP on " + port +
                        " (" + attempt + "/15)\n");
                }
                Thread.sleep(1000);
            }
        }
        if (socket == null) {
            writeLog(log, "[launcher] adbd not on TCP " + port + "\n");
            return -1;
        }

        try {
            socket.setTcpNoDelay(true);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            long deadline = nowMs() + SHELL_TIMEOUT_MS;

            byte[] banner = "host::\0".getBytes(StandardCharsets.US_ASCII);
            writePacket(out, A_CNXN, ADB_VERSION, MAX_PAYLOAD, banner);

            int authRounds = 0;
            while (true) {
                Packet p = readPacket(socket, in, deadline);
                if (p.command == A_AUTH && p.arg0 == AUTH_TOKEN) {
                    if (authRounds++ >= 2) {
                        writeLog(log, "[launcher] adb key not authorized\n");
                        return -1;
                    }
                    writeLog(log, "[launcher] adb AUTH token (" + p.data.length +
                        " bytes), signing\n");
                    byte[] sig;
                    try {
                        sig = signToken(key, p.data);
                    } catch (Exception e) {
                        writeLog(log, "[launcher] adb sign failed: " +
                            e.getMessage() + "\n");
                        return -1;
                    }
                    writePacket(out, A_AUTH, AUTH_SIGNATURE, 0, sig);
                    continue;
                }
                if (p.command == A_CNXN) {
                    break;
                }
                writeLog(log, "[launcher] unexpected adb packet " +
                    Integer.toHexString(p.command) + "\n");
                return -1;
            }
            writeLog(log, "[launcher] adb connected\n");

            byte[] cmdBytes = ("shell:" + command).getBytes(StandardCharsets.US_ASCII);
            byte[] openData = new byte[cmdBytes.length + 1];
            System.arraycopy(cmdBytes, 0, openData, 0, cmdBytes.length);
            writePacket(out, A_OPEN, 1, 0, openData);

            int rid = 0;
            byte[] tail = new byte[128];
            int tailLen = 0;
            byte[] marker = PARKED_MARKER.getBytes(StandardCharsets.US_ASCII);

            while (true) {
                Packet p = readPacket(socket, in, deadline);
                if (p.command == A_OKAY) {
                    rid = p.arg0;
                    continue;
                }
                if (p.command == A_WRTE) {
                    if (p.data.length > 0) {
                        writeLogBytes(log, p.data);
                        byte[] scan = new byte[tailLen + p.data.length];
                        System.arraycopy(tail, 0, scan, 0, tailLen);
                        System.arraycopy(p.data, 0, scan, tailLen, p.data.length);
                        if (contains(scan, marker)) {
                            writeLog(log,
                                "\n[launcher] exploit parked; closing adb socket\n");
                            return 0;
                        }
                        if (p.data.length >= tail.length) {
                            System.arraycopy(
                                p.data, p.data.length - tail.length,
                                tail, 0, tail.length
                            );
                            tailLen = tail.length;
                        } else if (tailLen + p.data.length <= tail.length) {
                            System.arraycopy(p.data, 0, tail, tailLen, p.data.length);
                            tailLen += p.data.length;
                        } else {
                            int drop = tailLen + p.data.length - tail.length;
                            System.arraycopy(tail, drop, tail, 0, tailLen - drop);
                            tailLen -= drop;
                            System.arraycopy(p.data, 0, tail, tailLen, p.data.length);
                            tailLen += p.data.length;
                        }
                    }
                    writePacket(out, A_OKAY, 1, rid, null);
                    continue;
                }
                if (p.command == A_CLSE) {
                    writeLog(log, "\n[launcher] adb shell closed\n");
                    return 0;
                }
                writeLog(log, "[launcher] unexpected shell packet " +
                    Integer.toHexString(p.command) + "\n");
                return -1;
            }
        } finally {
            try {
                socket.close();
            } catch (IOException ignored) {}
        }
    }

    private static RSAPrivateKey loadPrivateKey(String keyPath) throws Exception {
        String pem = readText(keyPath);
        String body = pem
            .replace("-----BEGIN PRIVATE KEY-----", "")
            .replace("-----END PRIVATE KEY-----", "")
            .replaceAll("\\s+", "");
        byte[] der = Base64.decode(body, Base64.DEFAULT);
        return (RSAPrivateKey) KeyFactory.getInstance("RSA")
            .generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    private static byte[] signToken(RSAPrivateKey key, byte[] token) throws Exception {
        byte[] prefix;
        if (token.length == 20) {
            prefix = SHA1_PREFIX;
        } else if (token.length == 32) {
            prefix = SHA256_PREFIX;
        } else {
            throw new IllegalArgumentException("unsupported adb token length " + token.length);
        }
        int keyBytes = (key.getModulus().bitLength() + 7) / 8;
        int digestInfoLen = prefix.length + token.length;
        int psLen = keyBytes - 3 - digestInfoLen;
        if (psLen < 8) {
            throw new IllegalArgumentException("RSA key too small");
        }
        byte[] em = new byte[keyBytes];
        em[0] = 0;
        em[1] = 1;
        for (int i = 0; i < psLen; i++) {
            em[2 + i] = (byte) 0xff;
        }
        em[2 + psLen] = 0;
        int off = 3 + psLen;
        System.arraycopy(prefix, 0, em, off, prefix.length);
        System.arraycopy(token, 0, em, off + prefix.length, token.length);
        Cipher cipher = Cipher.getInstance("RSA/ECB/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(em);
    }

    private static final class Packet {
        final int command;
        final int arg0;
        final int arg1;
        final byte[] data;

        Packet(int command, int arg0, int arg1, byte[] data) {
            this.command = command;
            this.arg0 = arg0;
            this.arg1 = arg1;
            this.data = data;
        }
    }

    private static void writePacket(OutputStream out, int command, int arg0,
                                    int arg1, byte[] data) throws IOException {
        int len = data == null ? 0 : data.length;
        int sum = 0;
        if (data != null) {
            for (byte b : data) {
                sum += b & 0xff;
            }
        }
        ByteBuffer header = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        header.putInt(command);
        header.putInt(arg0);
        header.putInt(arg1);
        header.putInt(len);
        header.putInt(sum);
        header.putInt(command ^ 0xffffffff);
        out.write(header.array());
        if (len > 0) {
            out.write(data);
        }
        out.flush();
    }

    private static Packet readPacket(Socket socket, InputStream in, long deadline)
        throws IOException {
        byte[] header = new byte[24];
        readFully(socket, in, header, deadline);
        ByteBuffer b = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
        int command = b.getInt();
        int arg0 = b.getInt();
        int arg1 = b.getInt();
        int len = b.getInt();
        b.getInt();
        int magic = b.getInt();
        if (magic != (command ^ 0xffffffff) || len < 0 || len > MAX_PAYLOAD) {
            throw new IOException("invalid adb header");
        }
        byte[] data = new byte[len];
        if (len > 0) {
            readFully(socket, in, data, deadline);
        }
        return new Packet(command, arg0, arg1, data);
    }

    private static void readFully(Socket socket, InputStream in, byte[] buf,
                                  long deadline) throws IOException {
        int off = 0;
        while (off < buf.length) {
            long remain = deadline - nowMs();
            if (remain <= 0) {
                throw new SocketTimeoutException("adb read timeout");
            }
            socket.setSoTimeout((int) Math.min(1000L, remain));
            int n;
            try {
                n = in.read(buf, off, buf.length - off);
            } catch (SocketTimeoutException e) {
                continue;
            }
            if (n < 0) {
                throw new EOFException("adb closed");
            }
            off += n;
        }
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        if (needle.length == 0 || haystack.length < needle.length) {
            return false;
        }
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    private static String readText(String path) throws IOException {
        try (InputStream in = new FileInputStream(path)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
            return out.toString(StandardCharsets.US_ASCII.name());
        }
    }

    private static long nowMs() {
        return System.nanoTime() / 1000000L;
    }

    private static void writeLog(FileOutputStream log, String text) {
        writeLogBytes(log, text.getBytes(StandardCharsets.UTF_8));
    }

    private static void writeLogBytes(FileOutputStream log, byte[] data) {
        try {
            log.write(data);
            log.flush();
        } catch (IOException ignored) {}
    }
}
