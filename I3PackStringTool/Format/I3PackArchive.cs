using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using I3PackStringTool.Crypto;

namespace I3PackStringTool.Format;

public sealed class PackDirEntry
{
    public uint Type { get; set; }
    public uint Id { get; set; }
    public uint Pad { get; set; }
    public ulong Offset { get; set; }
    public ulong Size { get; set; }
    public string NodeName { get; set; } = string.Empty;
    public bool HasFiles { get; set; }
    public string? RawNodeBase64 { get; set; }
}

public sealed class PackFileEntryMeta
{
    public int Index { get; set; }
    public string FileName { get; set; } = string.Empty;
    public uint Flags { get; set; }
    public uint OriginalSize { get; set; }
    public uint OriginalOffset { get; set; }
    public ushort V12Lo { get; set; }
    public uint V14 { get; set; }
    public ushort V15Hi { get; set; }
    public uint V16 { get; set; }
    public uint V17 { get; set; }
    public string RawEntryPlainBase64 { get; set; } = string.Empty;
    public DetectedEncoding Encoding { get; set; }
}

public sealed class PackManifest
{
    public string SourcePackName { get; set; } = string.Empty;
    public uint DirCount { get; set; }
    public ulong DirTableOffset { get; set; }
    public ulong DirTableSize { get; set; }
    public int FileNodeDirIndex { get; set; }
    public ushort PfnMask16 { get; set; }
    public string HeaderBeforeNode0Base64 { get; set; } = string.Empty;
    public string FileNodePrefixBase64 { get; set; } = string.Empty;
    public List<PackDirEntry> Directories { get; set; } = [];
    public List<PackFileEntryMeta> Files { get; set; } = [];
}

public sealed record PackFileRecord(
    int Index,
    string NodeName,
    string FileName,
    uint Flags,
    uint Size,
    uint Offset,
    byte[] Data);

public static class I3PackArchive
{
    private static readonly byte[] EncryptedPfn3Magic = [0x82, 0x32, 0x71, 0x98];

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static List<PackFileRecord> ReadAllFiles(string packPath, out PackManifest manifest)
    {
        byte[] pb = File.ReadAllBytes(packPath);
        if (pb.Length < 56 || pb[0] != (byte)'I' || pb[1] != (byte)'3' || pb[2] != (byte)'R' || pb[3] != (byte)'2')
        {
            throw new InvalidDataException($"'{packPath}' is not a valid I3R2 i3Pack archive.");
        }

        uint dirCount = I3PackCrypto.ReadUInt32LE(pb, 32);
        ulong dirOff = I3PackCrypto.ReadUInt64LE(pb, 36);
        ulong dirSize = I3PackCrypto.ReadUInt64LE(pb, 44);

        List<PackDirEntry> dirs = [];
        int fileNodeIdx = -1;
        ushort pfnMask16 = 0;
        byte[] fileNodePrefix = [];
        List<PackFileEntryMeta> fileMetas = [];
        List<PackFileRecord> records = [];

        for (int i = 0; i < dirCount; i++)
        {
            int eo = (int)dirOff + i * 28;
            uint type = I3PackCrypto.ReadUInt32LE(pb, eo);
            uint id = I3PackCrypto.ReadUInt32LE(pb, eo + 4);
            uint pad = I3PackCrypto.ReadUInt32LE(pb, eo + 8);
            ulong off = I3PackCrypto.ReadUInt64LE(pb, eo + 12);
            ulong sz = I3PackCrypto.ReadUInt64LE(pb, eo + 20);

            ReadOnlySpan<byte> node = pb.AsSpan((int)off, (int)sz);
            string nodeName = node.Length > 1 && node[0] < node.Length
                ? Encoding.ASCII.GetString(node.Slice(1, node[0]))
                : $"node_{i}";

            int mpos = node.IndexOf(EncryptedPfn3Magic);
            bool hasFiles = false;

            if (mpos >= 0 && mpos + 10 <= node.Length)
            {
                byte[] hdrDec = I3PackCrypto.BitRotateDecrypt(node.Slice(mpos, 8), 3);
                string magic = Encoding.ASCII.GetString(hdrDec, 0, 4);
                uint fileCount = BinaryPrimitives.ReadUInt32LittleEndian(hdrDec.AsSpan(4, 4));
                if (magic == "PFN3" && fileCount > 0)
                {
                    if (fileNodeIdx != -1)
                    {
                        throw new NotSupportedException("Multiple non-empty PFN3 file nodes in a single pack are not supported.");
                    }

                    hasFiles = true;
                    fileNodeIdx = i;
                    pfnMask16 = BinaryPrimitives.ReadUInt16LittleEndian(node.Slice(mpos + 8, 2));
                    fileNodePrefix = node.Slice(0, mpos + 10).ToArray();
                    ReadOnlySpan<byte> tbl = node.Slice(mpos + 10);

                    for (int fi = 0; fi < fileCount; fi++)
                    {
                        byte[] entPt = I3PackCrypto.DecryptByMask(tbl.Slice(fi * 92, 92), pfnMask16);
                        int nul = Array.IndexOf(entPt, (byte)0, 0, 64);
                        int nameLen = nul >= 0 ? nul : 64;
                        string fname = Encoding.ASCII.GetString(entPt, 0, nameLen);

                        uint v11 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(64, 4));
                        uint v12 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(68, 4));
                        uint v13 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(72, 4));
                        uint v14 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(76, 4));
                        uint v15 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(80, 4));
                        uint v16 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(84, 4));
                        uint v17 = BinaryPrimitives.ReadUInt32LittleEndian(entPt.AsSpan(88, 4));

                        uint fsize = (v12 >> 16) | ((v13 >> 16) << 16);
                        uint foff = (v15 & 0xFFFF) | ((v13 & 0xFFFF) << 16);

                        byte[] plainData = I3PackCrypto.DecryptPayload(pb.AsSpan((int)foff, (int)fsize), v11);
                        DetectedEncoding enc = StringCodec.DetectEncoding(fname, plainData);

                        fileMetas.Add(new PackFileEntryMeta
                        {
                            Index = fi,
                            FileName = fname,
                            Flags = v11,
                            OriginalSize = fsize,
                            OriginalOffset = foff,
                            V12Lo = (ushort)(v12 & 0xFFFF),
                            V14 = v14,
                            V15Hi = (ushort)(v15 >> 16),
                            V16 = v16,
                            V17 = v17,
                            RawEntryPlainBase64 = Convert.ToBase64String(entPt),
                            Encoding = enc
                        });

                        records.Add(new PackFileRecord(fi, nodeName, fname, v11, fsize, foff, plainData));
                    }
                }
            }

            dirs.Add(new PackDirEntry
            {
                Type = type,
                Id = id,
                Pad = pad,
                Offset = off,
                Size = sz,
                NodeName = nodeName,
                HasFiles = hasFiles,
                RawNodeBase64 = hasFiles ? null : Convert.ToBase64String(node)
            });
        }

        if (fileNodeIdx != 0)
        {
            throw new InvalidDataException($"Expected PFN3 file node at dir[0], found at dir[{fileNodeIdx}].");
        }

        ulong node0Off = dirs[0].Offset;
        manifest = new PackManifest
        {
            SourcePackName = Path.GetFileName(packPath),
            DirCount = dirCount,
            DirTableOffset = dirOff,
            DirTableSize = dirSize,
            FileNodeDirIndex = fileNodeIdx,
            PfnMask16 = pfnMask16,
            HeaderBeforeNode0Base64 = Convert.ToBase64String(pb.AsSpan(0, (int)node0Off)),
            FileNodePrefixBase64 = Convert.ToBase64String(fileNodePrefix),
            Directories = dirs,
            Files = fileMetas
        };

        return records;
    }

    public static PackManifest Unpack(string packPath, string workDir, bool alsoDecodeStrings = true)
    {
        List<PackFileRecord> files = ReadAllFiles(packPath, out PackManifest manifest);

        string rawDir = Path.Combine(workDir, "raw");
        string decodedDir = Path.Combine(workDir, "decoded");
        Directory.CreateDirectory(rawDir);
        if (alsoDecodeStrings)
        {
            Directory.CreateDirectory(decodedDir);
        }

        foreach (PackFileRecord rec in files)
        {
            string rawPath = Path.Combine(rawDir, rec.FileName);
            File.WriteAllBytes(rawPath, rec.Data);

            if (alsoDecodeStrings)
            {
                string decPath = Path.Combine(decodedDir, rec.FileName);
                StringCodec.DecodeFileToUtf8(rawPath, decPath);
            }
        }

        string manifestPath = Path.Combine(workDir, "manifest.json");
        File.WriteAllText(manifestPath, JsonSerializer.Serialize(manifest, JsonOpts), Encoding.UTF8);
        return manifest;
    }

    public static void RepackFromWorkDir(string workDir, string outputPackPath, bool fromDecoded = true)
    {
        string manifestPath = Path.Combine(workDir, "manifest.json");
        if (!File.Exists(manifestPath))
        {
            throw new FileNotFoundException($"manifest.json not found in '{workDir}'.");
        }

        PackManifest manifest = JsonSerializer.Deserialize<PackManifest>(File.ReadAllText(manifestPath), JsonOpts)
            ?? throw new InvalidDataException("Invalid manifest.json.");

        string rawDir = Path.Combine(workDir, "raw");
        string decodedDir = Path.Combine(workDir, "decoded");
        Directory.CreateDirectory(rawDir);

        Dictionary<string, byte[]> payloads = new(StringComparer.OrdinalIgnoreCase);

        foreach (PackFileEntryMeta meta in manifest.Files)
        {
            string rawPath = Path.Combine(rawDir, meta.FileName);
            string decPath = Path.Combine(decodedDir, meta.FileName);

            if (fromDecoded && File.Exists(decPath))
            {
                StringCodec.EncodeFileFromUtf8(decPath, rawPath, meta.Encoding);
            }

            if (!File.Exists(rawPath))
            {
                throw new FileNotFoundException($"Missing file '{meta.FileName}' in '{rawDir}'.");
            }

            payloads[meta.FileName] = File.ReadAllBytes(rawPath);
        }

        BuildAndVerifyPack(manifest, payloads, outputPackPath);
    }

    public static void BuildAndVerifyPack(
        PackManifest manifest,
        IReadOnlyDictionary<string, byte[]> plainPayloads,
        string outputPackPath)
    {
        byte[] headerBeforeNode0 = Convert.FromBase64String(manifest.HeaderBeforeNode0Base64);
        byte[] fileNodePrefix = Convert.FromBase64String(manifest.FileNodePrefixBase64);

        ulong node0Off = manifest.Directories[0].Offset;
        ulong node0Size = (ulong)(fileNodePrefix.Length + manifest.Files.Count * 92);
        ulong curOffset = node0Off + node0Size;

        List<byte[]> encryptedPayloads = new(manifest.Files.Count);
        using MemoryStream newPfnTable = new(manifest.Files.Count * 92);

        foreach (PackFileEntryMeta meta in manifest.Files)
        {
            byte[] plain = plainPayloads[meta.FileName];
            byte[] encPayload = I3PackCrypto.EncryptPayload(plain, meta.Flags);
            encryptedPayloads.Add(encPayload);

            uint fsize = (uint)encPayload.Length;
            uint foff = checked((uint)curOffset);
            curOffset += fsize;

            uint v12 = meta.V12Lo | ((fsize & 0xFFFFu) << 16);
            uint v13 = ((foff >> 16) & 0xFFFFu) | (((fsize >> 16) & 0xFFFFu) << 16);
            uint v15 = (foff & 0xFFFFu) | ((uint)meta.V15Hi << 16);

            byte[] entPlain = Convert.FromBase64String(meta.RawEntryPlainBase64);
            BinaryPrimitives.WriteUInt32LittleEndian(entPlain.AsSpan(64, 4), meta.Flags);
            BinaryPrimitives.WriteUInt32LittleEndian(entPlain.AsSpan(68, 4), v12);
            BinaryPrimitives.WriteUInt32LittleEndian(entPlain.AsSpan(72, 4), v13);
            BinaryPrimitives.WriteUInt32LittleEndian(entPlain.AsSpan(76, 4), meta.V14);
            BinaryPrimitives.WriteUInt32LittleEndian(entPlain.AsSpan(80, 4), v15);
            BinaryPrimitives.WriteUInt32LittleEndian(entPlain.AsSpan(84, 4), meta.V16);
            BinaryPrimitives.WriteUInt32LittleEndian(entPlain.AsSpan(88, 4), meta.V17);

            byte[] entEnc = I3PackCrypto.EncryptByMask(entPlain, manifest.PfnMask16);
            newPfnTable.Write(entEnc, 0, entEnc.Length);
        }

        // Update trailing non-file directory node offsets
        List<byte[]> tailNodes = [];
        byte[] outHeader = (byte[])headerBeforeNode0.Clone();

        // dir[0]
        WriteDirEntry(outHeader, (int)manifest.DirTableOffset, manifest.Directories[0], node0Off, node0Size);

        for (int i = 1; i < manifest.Directories.Count; i++)
        {
            PackDirEntry d = manifest.Directories[i];
            byte[] rawNode = Convert.FromBase64String(d.RawNodeBase64!);
            tailNodes.Add(rawNode);
            WriteDirEntry(outHeader, (int)manifest.DirTableOffset + i * 28, d, curOffset, (ulong)rawNode.Length);
            curOffset += (ulong)rawNode.Length;
        }

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outputPackPath))!);
        using (FileStream fs = File.Create(outputPackPath))
        {
            fs.Write(outHeader);
            fs.Write(fileNodePrefix);
            fs.Write(newPfnTable.GetBuffer(), 0, (int)newPfnTable.Length);
            foreach (byte[] blob in encryptedPayloads)
            {
                fs.Write(blob);
            }
            foreach (byte[] tn in tailNodes)
            {
                fs.Write(tn);
            }
        }

        // Auto-sign 16-byte ProtectionCode (HMAC-MD5 "Zepetto Inc.")
        I3PackCrypto.SignPackFile(outputPackPath);
        var (_, _, protOk) = I3PackCrypto.VerifyProtectionCode(outputPackPath);
        if (!protOk)
        {
            throw new InvalidDataException("Verification failed: ProtectionCode HMAC-MD5 mismatch.");
        }

        // Self-verification: decrypt every file back from the newly built pack and assert byte-for-byte equality
        List<PackFileRecord> verified = ReadAllFiles(outputPackPath, out PackManifest verifyManifest);
        if (verified.Count != manifest.Files.Count)
        {
            throw new InvalidDataException($"Verification failed: file count mismatch ({verified.Count} != {manifest.Files.Count}).");
        }

        for (int i = 0; i < verified.Count; i++)
        {
            PackFileRecord rec = verified[i];
            byte[] expected = plainPayloads[rec.FileName];
            if (!rec.Data.AsSpan().SequenceEqual(expected))
            {
                throw new InvalidDataException($"Verification failed: payload mismatch on '{rec.FileName}'.");
            }
        }

        if (verifyManifest.Directories.Count != manifest.Directories.Count)
        {
            throw new InvalidDataException("Verification failed: directory node count mismatch.");
        }
    }

    private static void WriteDirEntry(byte[] header, int offset, PackDirEntry d, ulong nodeOffset, ulong nodeSize)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(offset, 4), d.Type);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(offset + 4, 4), d.Id);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(offset + 8, 4), d.Pad);
        BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(offset + 12, 8), nodeOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(offset + 20, 8), nodeSize);
    }
}
