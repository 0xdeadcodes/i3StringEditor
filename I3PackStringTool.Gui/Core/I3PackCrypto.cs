using System.Buffers.Binary;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

namespace I3PackStringTool.Gui.Core;

/// <summary>
/// Point Blank 3.123 i3Pack encryption/decryption engine with multi-threaded chunk acceleration.
/// Matches client functions:
/// - sub_464A70 (BitRotateDecrypt) &amp; inverse BitRotateEncrypt
/// - sub_447190 / sub_464D70 / sub_464EB0 / sub_4658B0 (256-byte transpose block cipher)
/// - sub_4909A0 / sub_49EF50 (i3PackFile chunked payload &amp; PFN3 92-byte entry crypto)
/// </summary>
public static class I3PackCrypto
{
    public const uint FlagEncrypted = 0x08000000u;
    public const int KeyTableSize = 4096 * 3; // 12,288 bytes (VA 0x1179708)

    private static readonly byte[] KeyTable = LoadEmbeddedKeyTable();

    private static readonly byte[] V95Base =
    [
        0x01, 0x11, 0x21, 0x31, 0x41, 0x51, 0x61, 0x71,
        0x81, 0x91, 0xA1, 0xB1, 0xC1, 0xD1, 0xE1, 0xF1
    ];

    private static byte[] LoadEmbeddedKeyTable()
    {
        Assembly asm = typeof(I3PackCrypto).Assembly;
        const string resourceName = "I3PackStringTool.Resources.i3pack_keys.bin";
        using Stream? stream = asm.GetManifestResourceStream(resourceName);
        if (stream != null)
        {
            byte[] buf = new byte[stream.Length];
            stream.ReadExactly(buf);
            if (buf.Length == KeyTableSize)
            {
                return buf;
            }
        }

        string fallbackPath = Path.Combine(AppContext.BaseDirectory, "Resources", "i3pack_keys.bin");
        if (File.Exists(fallbackPath))
        {
            byte[] buf = File.ReadAllBytes(fallbackPath);
            if (buf.Length == KeyTableSize)
            {
                return buf;
            }
        }

        throw new InvalidOperationException(
            $"Embedded key table '{resourceName}' ({KeyTableSize} bytes) not found.");
    }

    public static byte[] BitRotateDecrypt(ReadOnlySpan<byte> data, int shift)
    {
        int n = data.Length;
        if (n == 0) return [];

        byte[] output = new byte[n];
        BitRotateDecryptInto(data, output, shift);
        return output;
    }

    private static void BitRotateDecryptInto(ReadOnlySpan<byte> data, Span<byte> output, int shift)
    {
        int n = data.Length;
        if (n == 0) return;

        byte last = data[n - 1];
        int inv = 8 - shift;
        for (int i = n - 1; i > 0; i--)
        {
            output[i] = (byte)((data[i] >> shift) | (data[i - 1] << inv));
        }

        output[0] = (byte)((data[0] >> shift) | (last << inv));
    }

    public static byte[] BitRotateEncrypt(ReadOnlySpan<byte> data, int shift)
    {
        int n = data.Length;
        if (n == 0) return [];

        byte[] output = new byte[n];
        BitRotateEncryptInto(data, output, shift);
        return output;
    }

    private static void BitRotateEncryptInto(ReadOnlySpan<byte> data, Span<byte> output, int shift)
    {
        int n = data.Length;
        if (n == 0) return;

        byte first = data[0];
        int inv = 8 - shift;
        for (int i = 0; i < n - 1; i++)
        {
            output[i] = (byte)((data[i] << shift) | (data[i + 1] >> inv));
        }

        output[n - 1] = (byte)((data[n - 1] << shift) | (first >> inv));
    }

    public static byte[] DecryptByMask(ReadOnlySpan<byte> data, ushort mask16)
    {
        int group = (mask16 >> 8) & 0xFF;
        int index = mask16 & 0xFF;
        if (group is >= 1 and <= 3)
        {
            int keyOffset = 4096 * (group - 1) + 16 * index;
            byte[] output = new byte[data.Length];
            Transform464EB0Into(data, output, KeyTable.AsSpan(keyOffset, 16), encrypt: false);
            return output;
        }

        return data.ToArray();
    }

    public static byte[] EncryptByMask(ReadOnlySpan<byte> data, ushort mask16)
    {
        int group = (mask16 >> 8) & 0xFF;
        int index = mask16 & 0xFF;
        if (group is >= 1 and <= 3)
        {
            int keyOffset = 4096 * (group - 1) + 16 * index;
            byte[] output = new byte[data.Length];
            Transform464EB0Into(data, output, KeyTable.AsSpan(keyOffset, 16), encrypt: true);
            return output;
        }

        return data.ToArray();
    }

    public static byte[] DecryptPayload(byte[] sourceBuffer, int offset, int length, uint flags, int maxDegreeOfParallelism = -1)
    {
        if ((flags & FlagEncrypted) == 0)
        {
            byte[] plainCopy = new byte[length];
            Buffer.BlockCopy(sourceBuffer, offset, plainCopy, 0, length);
            return plainCopy;
        }

        return TransformPayload(sourceBuffer, offset, length, flags, encrypt: false, maxDegreeOfParallelism);
    }

    public static byte[] EncryptPayload(byte[] plainBuffer, uint flags, int maxDegreeOfParallelism = -1)
    {
        if ((flags & FlagEncrypted) == 0)
        {
            byte[] copy = new byte[plainBuffer.Length];
            Buffer.BlockCopy(plainBuffer, 0, copy, 0, plainBuffer.Length);
            return copy;
        }

        return TransformPayload(plainBuffer, 0, plainBuffer.Length, flags, encrypt: true, maxDegreeOfParallelism);
    }

    private static byte[] TransformPayload(
        byte[] srcBuf,
        int baseOffset,
        int totalLength,
        uint flags,
        bool encrypt,
        int maxDegreeOfParallelism)
    {
        if (totalLength == 0) return [];

        ushort mask16 = (ushort)(flags & 0xFFFF);
        int chunkSize = mask16 != 0 ? 0x10000 : 2048;
        int chunkCount = (totalLength + chunkSize - 1) / chunkSize;
        byte[] output = new byte[totalLength];

        int group = (mask16 >> 8) & 0xFF;
        int index = mask16 & 0xFF;
        bool useKeyTable = mask16 != 0 && group is >= 1 and <= 3;
        int keyOffset = useKeyTable ? 4096 * (group - 1) + 16 * index : 0;

        void ProcessChunk(int ci)
        {
            int relPos = ci * chunkSize;
            int len = Math.Min(chunkSize, totalLength - relPos);
            ReadOnlySpan<byte> inSlice = srcBuf.AsSpan(baseOffset + relPos, len);
            Span<byte> outSlice = output.AsSpan(relPos, len);

            if (mask16 != 0)
            {
                if (useKeyTable)
                {
                    Transform464EB0Into(inSlice, outSlice, KeyTable.AsSpan(keyOffset, 16), encrypt);
                }
                else
                {
                    inSlice.CopyTo(outSlice);
                }
            }
            else
            {
                if (encrypt)
                    BitRotateEncryptInto(inSlice, outSlice, 3);
                else
                    BitRotateDecryptInto(inSlice, outSlice, 3);
            }
        }

        if (chunkCount >= 4 && maxDegreeOfParallelism != 1)
        {
            ParallelOptions opts = new()
            {
                MaxDegreeOfParallelism = maxDegreeOfParallelism > 0 ? maxDegreeOfParallelism : Environment.ProcessorCount
            };
            Parallel.For(0, chunkCount, opts, ProcessChunk);
        }
        else
        {
            for (int ci = 0; ci < chunkCount; ci++)
            {
                ProcessChunk(ci);
            }
        }

        return output;
    }

    private static void Transform464EB0Into(ReadOnlySpan<byte> src, Span<byte> output, ReadOnlySpan<byte> key16, bool encrypt)
    {
        int totalLen = src.Length;
        if (totalLen == 0) return;

        byte v93 = (byte)(totalLen & 0xFF);

        Span<byte> buf = stackalloc byte[256];
        Span<byte> mat = stackalloc byte[256];
        Span<byte> dst = stackalloc byte[256];

        Span<byte> v20 = stackalloc byte[16];
        Span<byte> v21 = stackalloc byte[16];
        Span<byte> v26 = stackalloc byte[16];
        Span<byte> v31 = stackalloc byte[16];
        Span<byte> v32 = stackalloc byte[16];
        Span<byte> v40 = stackalloc byte[16];
        Span<byte> v41 = stackalloc byte[16];
        Span<byte> v42 = stackalloc byte[16];
        Span<byte> v47 = stackalloc byte[16];
        Span<byte> v52 = stackalloc byte[16];
        Span<byte> v58 = stackalloc byte[16];
        Span<byte> v65 = stackalloc byte[16];
        Span<byte> v66 = stackalloc byte[16];
        Span<byte> v68 = stackalloc byte[16];
        Span<byte> v71 = stackalloc byte[16];
        Span<byte> v73 = stackalloc byte[16];
        Span<byte> v80 = stackalloc byte[16];
        Span<byte> v80Next = stackalloc byte[16];

        for (int c = 0; c < 16; c++)
        {
            byte b95 = V95Base[c];
            v20[c] = (byte)(b95 + 1);
            v21[c] = (byte)(v20[c] + 1);
            v26[c] = (byte)(v93 - v21[c]);
            v31[c] = (byte)(v21[c] + 1);
            v32[c] = (byte)(v31[c] + 1);
            v40[c] = (byte)(v32[c] + 1);
            v41[c] = (byte)(v40[c] + 1);
            v42[c] = (byte)(v41[c] + 1);
            v47[c] = (byte)(v42[c] + 1);
            v52[c] = (byte)(v47[c] + 1);
            v58[c] = (byte)(v52[c] + 1);
            v65[c] = (byte)(v58[c] ^ v93);
            v66[c] = (byte)(v58[c] + 1);
            v68[c] = (byte)(v66[c] + 1);
            v71[c] = (byte)(v68[c] + v93);
            v73[c] = (byte)(v68[c] + 1);
            v80[c] = (byte)(v73[c] + 1);
            v80Next[c] = (byte)(v80[c] + 1);
        }

        int pos = 0;
        while (pos < totalLen)
        {
            int n = Math.Min(256, totalLen - pos);
            src.Slice(pos, n).CopyTo(buf);
            if (n < 256)
            {
                buf.Slice(n).Clear();
            }

            Transpose16x16(buf, mat);

            if (!encrypt)
            {
                for (int c = 0; c < 16; c++)
                {
                    mat[0 * 16 + c] = (byte)((byte)(mat[0 * 16 + c] - key16[0]) ^ V95Base[c]);
                    mat[1 * 16 + c] = (byte)((byte)(mat[1 * 16 + c] - key16[1] - V95Base[c]) ^ v20[c]);
                    mat[2 * 16 + c] = (byte)((byte)(mat[2 * 16 + c] - key16[2] + v20[c]) ^ v21[c]);
                    mat[3 * 16 + c] = (byte)((byte)(mat[3 * 16 + c] - key16[3] - v26[c]) ^ v31[c]);
                    mat[4 * 16 + c] = (byte)((byte)(mat[4 * 16 + c] - key16[4] + (byte)(v93 - v31[c])) ^ v32[c]);
                    mat[5 * 16 + c] = (byte)((byte)(mat[5 * 16 + c] - key16[5] - v93) ^ v40[c]);
                    mat[6 * 16 + c] = (byte)((byte)(mat[6 * 16 + c] - key16[6] + v93) ^ v41[c]);
                    mat[7 * 16 + c] = (byte)((byte)((mat[7 * 16 + c] ^ v93) - key16[7]) ^ v42[c]);
                    mat[8 * 16 + c] = (byte)((byte)((mat[8 * 16 + c] ^ v42[c]) - key16[8]) ^ v47[c]);
                    mat[9 * 16 + c] = (byte)((byte)((mat[9 * 16 + c] ^ (byte)(v93 - v47[c])) - key16[9]) ^ v52[c]);
                    mat[10 * 16 + c] = (byte)((byte)(mat[10 * 16 + c] - key16[10] - (byte)(v52[c] ^ v93)) ^ v58[c]);
                    mat[11 * 16 + c] = (byte)((byte)(mat[11 * 16 + c] - key16[11] + v65[c]) ^ v66[c]);
                    mat[12 * 16 + c] = (byte)((byte)((mat[12 * 16 + c] ^ (byte)(v66[c] ^ v93)) - key16[12]) ^ v68[c]);
                    mat[13 * 16 + c] = (byte)((byte)(mat[13 * 16 + c] - key16[13] - v71[c]) ^ v73[c]);
                    mat[14 * 16 + c] = (byte)((byte)(mat[14 * 16 + c] - key16[14] + (byte)(v73[c] + v93)) ^ v80[c]);
                    mat[15 * 16 + c] = (byte)((byte)(((byte)(v80[c] + v93) ^ mat[15 * 16 + c]) - key16[15]) ^ v80Next[c]);
                }
            }
            else
            {
                for (int c = 0; c < 16; c++)
                {
                    mat[0 * 16 + c] = (byte)((mat[0 * 16 + c] ^ V95Base[c]) + key16[0]);
                    mat[1 * 16 + c] = (byte)((mat[1 * 16 + c] ^ v20[c]) + V95Base[c] + key16[1]);
                    mat[2 * 16 + c] = (byte)((mat[2 * 16 + c] ^ v21[c]) - v20[c] + key16[2]);
                    mat[3 * 16 + c] = (byte)((mat[3 * 16 + c] ^ v31[c]) + v26[c] + key16[3]);
                    mat[4 * 16 + c] = (byte)((mat[4 * 16 + c] ^ v32[c]) - (byte)(v93 - v31[c]) + key16[4]);
                    mat[5 * 16 + c] = (byte)((mat[5 * 16 + c] ^ v40[c]) + v93 + key16[5]);
                    mat[6 * 16 + c] = (byte)((mat[6 * 16 + c] ^ v41[c]) - v93 + key16[6]);
                    mat[7 * 16 + c] = (byte)((byte)((mat[7 * 16 + c] ^ v42[c]) + key16[7]) ^ v93);
                    mat[8 * 16 + c] = (byte)((byte)((mat[8 * 16 + c] ^ v47[c]) + key16[8]) ^ v42[c]);
                    mat[9 * 16 + c] = (byte)((byte)((mat[9 * 16 + c] ^ v52[c]) + key16[9]) ^ (byte)(v93 - v47[c]));
                    mat[10 * 16 + c] = (byte)((mat[10 * 16 + c] ^ v58[c]) + (byte)(v52[c] ^ v93) + key16[10]);
                    mat[11 * 16 + c] = (byte)((mat[11 * 16 + c] ^ v66[c]) - v65[c] + key16[11]);
                    mat[12 * 16 + c] = (byte)((byte)((mat[12 * 16 + c] ^ v68[c]) + key16[12]) ^ (byte)(v66[c] ^ v93));
                    mat[13 * 16 + c] = (byte)((mat[13 * 16 + c] ^ v73[c]) + v71[c] + key16[13]);
                    mat[14 * 16 + c] = (byte)((mat[14 * 16 + c] ^ v80[c]) - (byte)(v73[c] + v93) + key16[14]);
                    mat[15 * 16 + c] = (byte)((byte)((mat[15 * 16 + c] ^ v80Next[c]) + key16[15]) ^ (byte)(v80[c] + v93));
                }
            }

            Transpose16x16(mat, dst);
            dst.Slice(0, n).CopyTo(output.Slice(pos, n));
            pos += n;
        }
    }

    private static void Transpose16x16(ReadOnlySpan<byte> src, Span<byte> dst)
    {
        for (int r = 0; r < 16; r++)
        {
            int rowBase = r * 16;
            for (int c = 0; c < 16; c++)
            {
                dst[rowBase + c] = src[c * 16 + r];
            }
        }
    }

    public static uint ReadUInt32LE(ReadOnlySpan<byte> span, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(offset, 4));

    public static ushort ReadUInt16LE(ReadOnlySpan<byte> span, int offset) =>
        BinaryPrimitives.ReadUInt16LittleEndian(span.Slice(offset, 2));

    public static ulong ReadUInt64LE(ReadOnlySpan<byte> span, int offset) =>
        BinaryPrimitives.ReadUInt64LittleEndian(span.Slice(offset, 8));

    // -------------------------------------------------------------------------
    // i3ResourceFile::CheckProtectionCode (sub_4468C0 -> sub_44B920)
    // HMAC-MD5("Zepetto Inc.", UPPER(basename) || header[4..188 with 60..76=0xFF] || body[188..EOF])
    // -------------------------------------------------------------------------

    private static readonly byte[] ProtectionKey = Encoding.ASCII.GetBytes("Zepetto Inc.");
    public const int ProtectionCodeFileOffset = 60; // 0x3C
    public const int ProtectionHeaderEnd = 188;     // 0xBC

    public static byte[] ComputeProtectionCode(string packFileName, ReadOnlySpan<byte> packBytes)
    {
        if (packBytes.Length < ProtectionHeaderEnd ||
            packBytes[0] != (byte)'I' || packBytes[1] != (byte)'3' ||
            packBytes[2] != (byte)'R' || packBytes[3] != (byte)'2')
        {
            throw new InvalidDataException($"'{packFileName}' bukan file I3R2 .i3Pack yang valid (min 188 byte).");
        }

        string baseNameUpper = Path.GetFileName(packFileName).ToUpperInvariant();
        byte[] nameBytes = Encoding.ASCII.GetBytes(baseNameUpper);

        byte[] headerMasked = new byte[184];
        packBytes.Slice(4, 184).CopyTo(headerMasked);
        headerMasked.AsSpan(ProtectionCodeFileOffset - 4, 16).Fill(0xFF);

        using IncrementalHash hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.MD5, ProtectionKey);
        hmac.AppendData(nameBytes);
        hmac.AppendData(headerMasked);
        if (packBytes.Length > ProtectionHeaderEnd)
        {
            hmac.AppendData(packBytes.Slice(ProtectionHeaderEnd));
        }

        return hmac.GetHashAndReset();
    }

    public static byte[] ComputeProtectionCodeFromFile(string packPath)
    {
        using FileStream fs = new(packPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536);
        if (fs.Length < ProtectionHeaderEnd)
        {
            throw new InvalidDataException($"'{packPath}' terlalu kecil untuk I3R2 .i3Pack.");
        }

        byte[] prefix = new byte[ProtectionHeaderEnd];
        fs.ReadExactly(prefix);
        if (prefix[0] != (byte)'I' || prefix[1] != (byte)'3' || prefix[2] != (byte)'R' || prefix[3] != (byte)'2')
        {
            throw new InvalidDataException($"'{packPath}' bukan file I3R2 .i3Pack.");
        }

        string baseNameUpper = Path.GetFileName(packPath).ToUpperInvariant();
        byte[] nameBytes = Encoding.ASCII.GetBytes(baseNameUpper);
        prefix.AsSpan(ProtectionCodeFileOffset, 16).Fill(0xFF);

        using IncrementalHash hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.MD5, ProtectionKey);
        hmac.AppendData(nameBytes);
        hmac.AppendData(prefix.AsSpan(4, 184));

        byte[] buf = new byte[65536];
        int read;
        while ((read = fs.Read(buf, 0, buf.Length)) > 0)
        {
            hmac.AppendData(buf.AsSpan(0, read));
        }

        return hmac.GetHashAndReset();
    }

    public static (byte[] Stored, byte[] Computed, bool IsValid) VerifyProtectionCode(string packPath)
    {
        byte[] stored = new byte[16];
        using (FileStream fs = new(packPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            if (fs.Length < ProtectionHeaderEnd)
            {
                throw new InvalidDataException($"'{packPath}' terlalu kecil untuk I3R2 .i3Pack.");
            }
            fs.Position = ProtectionCodeFileOffset;
            fs.ReadExactly(stored);
        }

        byte[] computed = ComputeProtectionCodeFromFile(packPath);
        bool valid = stored.AsSpan().SequenceEqual(computed);
        return (stored, computed, valid);
    }

    public static byte[] SignPackFile(string packPath)
    {
        byte[] computed = ComputeProtectionCodeFromFile(packPath);
        using (FileStream fs = new(packPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            fs.Position = ProtectionCodeFileOffset;
            fs.Write(computed, 0, 16);
        }
        return computed;
    }

    // -------------------------------------------------------------------------
    // FileList.dat encryption / decryption (sub_1029420 -> sub_447190)
    // mask16 = (len & 0xFF) | (((-len & 1) + 1) << 8)
    // -------------------------------------------------------------------------

    public static ushort GetFileListDatMask(int byteLength)
    {
        int group = ((-byteLength) & 1) + 1; // even -> 1, odd -> 2
        return (ushort)((byteLength & 0xFF) | (group << 8));
    }

    public static byte[] DecryptFileListDat(ReadOnlySpan<byte> encrypted)
    {
        ushort mask16 = GetFileListDatMask(encrypted.Length);
        return DecryptByMask(encrypted, mask16);
    }

    public static byte[] EncryptFileListDat(ReadOnlySpan<byte> plaintext)
    {
        ushort mask16 = GetFileListDatMask(plaintext.Length);
        return EncryptByMask(plaintext, mask16);
    }
}
