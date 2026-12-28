using System.Text;
using I3PackStringTool.Crypto;
using I3PackStringTool.Format;

namespace I3PackStringTool;

internal static class Program
{
    private static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;

        if (args.Length == 0)
        {
            return RunInteractiveMenu();
        }

        return ExecuteCommand(args);
    }

    private static int ExecuteCommand(string[] args)
    {
        try
        {
            string cmd = args[0].Trim().ToLowerInvariant();
            switch (cmd)
            {
                case "list":
                    RequireArgs(args, 2, "list <input.i3Pack>");
                    CmdList(args[1]);
                    return 0;

                case "unpack":
                    RequireArgs(args, 3, "unpack <input.i3Pack> <workDir> [--raw-only]");
                    bool decodeToo = !args.Any(a => a.Equals("--raw-only", StringComparison.OrdinalIgnoreCase));
                    CmdUnpack(args[1], args[2], decodeToo);
                    return 0;

                case "decode":
                    RequireArgs(args, 3, "decode <inputFileOrDir> <outputFileOrDir>");
                    CmdDecode(args[1], args[2]);
                    return 0;

                case "encode":
                    RequireArgs(args, 3, "encode <inputFileOrDir> <outputFileOrDir> [utf16|utf8|utf8bom]");
                    DetectedEncoding enc = args.Length >= 4 ? ParseEncodingArg(args[3]) : DetectedEncoding.Utf16LeBom;
                    CmdEncode(args[1], args[2], enc);
                    return 0;

                case "repack":
                    RequireArgs(args, 3, "repack <workDir> <output.i3Pack> [--from-raw]");
                    bool fromDecoded = !args.Any(a => a.Equals("--from-raw", StringComparison.OrdinalIgnoreCase));
                    CmdRepack(args[1], args[2], fromDecoded);
                    return 0;

                case "merge":
                    RequireArgs(args, 4, "merge <base.i3Pack> <ref.i3Pack> <output.i3Pack>");
                    CmdMergeLocale(args[1], args[2], args[3]);
                    return 0;

                case "sign":
                    RequireArgs(args, 2, "sign <fileOrDir.i3Pack>");
                    CmdSign(args[1]);
                    return 0;

                case "verify-prot":
                    RequireArgs(args, 2, "verify-prot <fileOrDir.i3Pack>");
                    CmdVerifyProt(args[1]);
                    return 0;

                case "scan-filelist":
                    RequireArgs(args, 2, "scan-filelist <gameDir> [Config.i3Pack]");
                    CmdScanFileList(args[1], args.Length >= 3 ? args[2] : null);
                    return 0;

                case "rehash-filelist":
                    RequireArgs(args, 2, "rehash-filelist <gameDir> [Config.i3Pack]");
                    CmdRehashFileList(args[1], args.Length >= 3 ? args[2] : null);
                    return 0;

                case "help":
                case "-h":
                case "--help":
                    PrintUsage();
                    return 0;

                default:
                    Console.Error.WriteLine($"Command tidak dikenal: '{args[0]}'");
                    PrintUsage();
                    return 1;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[ERROR] {ex.Message}");
            return 1;
        }
    }

    private static void CmdList(string packPath)
    {
        List<PackFileRecord> files = I3PackArchive.ReadAllFiles(packPath, out PackManifest manifest);
        Console.WriteLine($"Archive : {packPath}");
        Console.WriteLine($"Nodes   : {manifest.Directories.Count} | PFN3 Mask: 0x{manifest.PfnMask16:X4} | Files: {files.Count}");
        Console.WriteLine(new string('-', 88));
        Console.WriteLine($"{"#",-4} {"FileName",-40} {"Flags",-12} {"Size",10} {"Offset",12} {"Encoding",-10}");
        Console.WriteLine(new string('-', 88));
        for (int i = 0; i < files.Count; i++)
        {
            PackFileRecord f = files[i];
            DetectedEncoding enc = manifest.Files[i].Encoding;
            Console.WriteLine($"{f.Index,-4} {f.FileName,-40} 0x{f.Flags:X8}   {f.Size,10:N0} 0x{f.Offset:X8}   {enc}");
        }
    }

    private static void CmdUnpack(string packPath, string workDir, bool alsoDecode)
    {
        Console.WriteLine($"[UNPACK] Membongkar: {packPath}");
        PackManifest manifest = I3PackArchive.Unpack(packPath, workDir, alsoDecode);
        Console.WriteLine($"[OK] {manifest.Files.Count} file diekstrak ke:");
        Console.WriteLine($"     - Raw (decrypted) : {Path.Combine(workDir, "raw")}");
        if (alsoDecode)
        {
            Console.WriteLine($"     - Decoded (UTF-8) : {Path.Combine(workDir, "decoded")}");
        }
        Console.WriteLine($"     - Manifest        : {Path.Combine(workDir, "manifest.json")}");
    }

    private static void CmdDecode(string inputPath, string outputPath)
    {
        if (File.Exists(inputPath))
        {
            DetectedEncoding enc = StringCodec.DecodeFileToUtf8(inputPath, outputPath);
            Console.WriteLine($"[DECODE] {Path.GetFileName(inputPath)} ({enc}) -> UTF-8: {outputPath}");
            return;
        }

        if (Directory.Exists(inputPath))
        {
            Directory.CreateDirectory(outputPath);
            int count = 0;
            foreach (string file in Directory.GetFiles(inputPath))
            {
                string name = Path.GetFileName(file);
                string dst = Path.Combine(outputPath, name);
                DetectedEncoding enc = StringCodec.DecodeFileToUtf8(file, dst);
                Console.WriteLine($"  [DECODE] {name,-40} ({enc}) -> UTF-8");
                count++;
            }
            Console.WriteLine($"[OK] Total {count} file di-decode ke '{outputPath}'.");
            return;
        }

        throw new FileNotFoundException($"Input tidak ditemukan: '{inputPath}'");
    }

    private static void CmdEncode(string inputPath, string outputPath, DetectedEncoding targetEncoding)
    {
        if (File.Exists(inputPath))
        {
            StringCodec.EncodeFileFromUtf8(inputPath, outputPath, targetEncoding);
            Console.WriteLine($"[ENCODE] {Path.GetFileName(inputPath)} -> {targetEncoding}: {outputPath}");
            return;
        }

        if (Directory.Exists(inputPath))
        {
            Directory.CreateDirectory(outputPath);
            int count = 0;
            foreach (string file in Directory.GetFiles(inputPath))
            {
                string name = Path.GetFileName(file);
                string dst = Path.Combine(outputPath, name);
                DetectedEncoding enc = Path.GetExtension(name).Equals(".txt", StringComparison.OrdinalIgnoreCase)
                    ? targetEncoding
                    : DetectedEncoding.Binary;
                StringCodec.EncodeFileFromUtf8(file, dst, enc);
                Console.WriteLine($"  [ENCODE] {name,-40} -> {enc}");
                count++;
            }
            Console.WriteLine($"[OK] Total {count} file di-encode ke '{outputPath}'.");
            return;
        }

        throw new FileNotFoundException($"Input tidak ditemukan: '{inputPath}'");
    }

    private static void CmdRepack(string workDir, string outputPackPath, bool fromDecoded)
    {
        Console.WriteLine($"[REPACK] Sumber : {workDir} (mode={(fromDecoded ? "encode dari decoded\\ UTF-8" : "langsung dari raw\\")})");
        I3PackArchive.RepackFromWorkDir(workDir, outputPackPath, fromDecoded);
        long size = new FileInfo(outputPackPath).Length;
        Console.WriteLine($"[OK] Repack & verifikasi dekripsi ulang 100% LULUS!");
        Console.WriteLine($"     Output : {outputPackPath} ({size:N0} bytes)");
    }

    private static void CmdMergeLocale(string basePackPath, string refPackPath, string outputPackPath)
    {
        Console.WriteLine($"[MERGE] Base : {basePackPath}");
        Console.WriteLine($"[MERGE] Ref  : {refPackPath}");

        List<PackFileRecord> baseFiles = I3PackArchive.ReadAllFiles(basePackPath, out PackManifest baseManifest);
        List<PackFileRecord> refFiles = I3PackArchive.ReadAllFiles(refPackPath, out PackManifest refManifest);

        // Index reference files by normalized suffix-stripped name (e.g. "Weapon" for Weapon_SEAsia.txt)
        Dictionary<string, (PackFileRecord Rec, DetectedEncoding Enc)> refByCanonical = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < refFiles.Count; i++)
        {
            string canon = CanonicalLocaleFileName(refFiles[i].FileName);
            refByCanonical[canon] = (refFiles[i], refManifest.Files[i].Encoding);
        }

        Dictionary<string, byte[]> mergedPayloads = new(StringComparer.OrdinalIgnoreCase);
        int totalMatched = 0, totalFallback = 0, totalKept = 0;

        for (int i = 0; i < baseFiles.Count; i++)
        {
            PackFileRecord bf = baseFiles[i];
            DetectedEncoding bEnc = baseManifest.Files[i].Encoding;
            string canon = CanonicalLocaleFileName(bf.FileName);

            if (!refByCanonical.TryGetValue(canon, out var refEntry))
            {
                mergedPayloads[bf.FileName] = bf.Data;
                Console.WriteLine($"  [{i,2}] {bf.FileName,-38} -> kept (no ref match)");
                continue;
            }

            if (bf.FileName.EndsWith(".xlsx", StringComparison.OrdinalIgnoreCase))
            {
                mergedPayloads[bf.FileName] = refEntry.Rec.Data;
                Console.WriteLine($"  [{i,2}] {bf.FileName,-38} -> copied ref xlsx ({refEntry.Rec.Data.Length:N0}B)");
            }
            else if (bf.FileName.Equals("ServerChannel.txt", StringComparison.OrdinalIgnoreCase))
            {
                (byte[] merged, int rep) = StringCodec.MergeServerChannelIni(bf.Data, bEnc, refEntry.Rec.Data, refEntry.Enc);
                mergedPayloads[bf.FileName] = merged;
                Console.WriteLine($"  [{i,2}] {bf.FileName,-38} -> merged INI fields={rep} ({merged.Length:N0}B)");
            }
            else if (bf.FileName.Equals("SDFText.txt", StringComparison.OrdinalIgnoreCase))
            {
                byte[] merged = StringCodec.MergeSdfText(bf.Data, bEnc, refEntry.Rec.Data, refEntry.Enc);
                mergedPayloads[bf.FileName] = merged;
                Console.WriteLine($"  [{i,2}] {bf.FileName,-38} -> union SDF glyphs ({merged.Length:N0}B)");
            }
            else if (bf.FileName.StartsWith("StrTbl_Filter_", StringComparison.OrdinalIgnoreCase))
            {
                mergedPayloads[bf.FileName] = bf.Data;
                Console.WriteLine($"  [{i,2}] {bf.FileName,-38} -> kept base filter ({bf.Data.Length:N0}B)");
            }
            else
            {
                (byte[] merged, int matched, int fb, int kept) = StringCodec.MergeKeyValueTable(bf.Data, bEnc, refEntry.Rec.Data, refEntry.Enc);
                mergedPayloads[bf.FileName] = merged;
                totalMatched += matched;
                totalFallback += fb;
                totalKept += kept;
                Console.WriteLine($"  [{i,2}] {bf.FileName,-38} -> Ref={matched,5} Fallback={fb,4} Kept={kept,4} ({merged.Length,7:N0}B)");
            }
        }

        I3PackArchive.BuildAndVerifyPack(baseManifest, mergedPayloads, outputPackPath);
        long outSize = new FileInfo(outputPackPath).Length;
        Console.WriteLine($"\n[OK] Total: Ref={totalMatched:N0}, Fallback={totalFallback:N0}, Kept={totalKept:N0}");
        Console.WriteLine($"[OK] Output & verifikasi 100% LULUS: {outputPackPath} ({outSize:N0} bytes)");
    }

    private static string CanonicalLocaleFileName(string fileName)
    {
        string ext = Path.GetExtension(fileName);
        string stem = Path.GetFileNameWithoutExtension(fileName);
        if (stem.StartsWith("StrTbl_Filter_", StringComparison.OrdinalIgnoreCase))
        {
            return fileName;
        }

        int lastUnderscore = stem.LastIndexOf('_');
        if (lastUnderscore > 0)
        {
            string suffix = stem[(lastUnderscore + 1)..];
            if (suffix.Equals("Brazil", StringComparison.OrdinalIgnoreCase) ||
                suffix.Equals("SEAsia", StringComparison.OrdinalIgnoreCase) ||
                suffix.Equals("English", StringComparison.OrdinalIgnoreCase) ||
                suffix.Equals("Indonesia", StringComparison.OrdinalIgnoreCase) ||
                suffix.Equals("Thailand", StringComparison.OrdinalIgnoreCase) ||
                suffix.Equals("Taiwan", StringComparison.OrdinalIgnoreCase) ||
                suffix.Equals("Turkey", StringComparison.OrdinalIgnoreCase) ||
                suffix.Equals("Russia", StringComparison.OrdinalIgnoreCase))
            {
                return stem[..lastUnderscore] + ext;
            }
        }

        return fileName;
    }

    private static DetectedEncoding ParseEncodingArg(string arg) => arg.Trim().ToLowerInvariant() switch
    {
        "utf16" or "utf-16" or "utf16le" or "utf-16le-bom" => DetectedEncoding.Utf16LeBom,
        "utf8bom" or "utf-8-bom" => DetectedEncoding.Utf8Bom,
        "utf8" or "utf-8" => DetectedEncoding.Utf8,
        "binary" or "raw" => DetectedEncoding.Binary,
        _ => throw new ArgumentException($"Encoding tidak dikenal: '{arg}'. Gunakan utf16 | utf8 | utf8bom.")
    };

    private static void RequireArgs(string[] args, int min, string usage)
    {
        if (args.Length < min)
        {
            throw new ArgumentException($"Argumen kurang. Pemakaian: I3PackStringTool {usage}");
        }
    }

    private static int RunInteractiveMenu()
    {
        while (true)
        {
            Console.WriteLine();
            Console.WriteLine("============================================================");
            Console.WriteLine("  Point Blank 3.123 - i3Pack String Unpack/Decode/Repack");
            Console.WriteLine("============================================================");
            Console.WriteLine("  1. List isi .i3Pack");
            Console.WriteLine("  2. Unpack .i3Pack + Decode String ke UTF-8");
            Console.WriteLine("  3. Encode String UTF-8 + Repack kembali ke .i3Pack");
            Console.WriteLine("  4. Decode file/folder string saja (PB UTF-16LE -> UTF-8)");
            Console.WriteLine("  5. Encode file/folder string saja (UTF-8 -> PB UTF-16LE)");
            Console.WriteLine("  6. Merge Locale (mis. Brazil + SEAsia English -> .i3Pack)");
            Console.WriteLine("  0. Keluar");
            Console.Write("\nPilih menu [0-6]: ");

            string? choice = Console.ReadLine()?.Trim();
            if (choice is null or "0")
            {
                return 0;
            }

            switch (choice)
            {
                case "1":
                    ExecuteCommand(["list", Prompt("Path file .i3Pack")]);
                    break;
                case "2":
                    ExecuteCommand(["unpack", Prompt("Path file .i3Pack"), Prompt("Folder output kerja (workDir)")]);
                    break;
                case "3":
                    ExecuteCommand(["repack", Prompt("Folder kerja hasil unpack (workDir)"), Prompt("Path output .i3Pack")]);
                    break;
                case "4":
                    ExecuteCommand(["decode", Prompt("File/folder input string PB"), Prompt("File/folder output UTF-8")]);
                    break;
                case "5":
                    ExecuteCommand(["encode", Prompt("File/folder input UTF-8"), Prompt("File/folder output PB UTF-16LE"), "utf16"]);
                    break;
                case "6":
                    ExecuteCommand(["merge", Prompt("Path base .i3Pack (mis. Brazil)"), Prompt("Path ref .i3Pack (mis. SEAsia)"), Prompt("Path output .i3Pack")]);
                    break;
                default:
                    Console.WriteLine("Pilihan tidak valid.");
                    break;
            }
        }
    }

    private static string Prompt(string label)
    {
        Console.Write($"{label}: ");
        return (Console.ReadLine() ?? string.Empty).Trim().Trim('"');
    }

    private static void CmdSign(string targetPath)
    {
        if (File.Exists(targetPath))
        {
            byte[] code = I3PackCrypto.SignPackFile(targetPath);
            var (_, _, ok) = I3PackCrypto.VerifyProtectionCode(targetPath);
            Console.WriteLine($"[SIGN] {Path.GetFileName(targetPath)} -> {Convert.ToHexString(code).ToLowerInvariant()} (Verify={ok})");
            return;
        }
        if (Directory.Exists(targetPath))
        {
            string[] files = Directory.GetFiles(targetPath, "*.i3Pack");
            int signed = 0;
            foreach (string f in files)
            {
                try
                {
                    byte[] code = I3PackCrypto.SignPackFile(f);
                    Console.WriteLine($"  [SIGN] {Path.GetFileName(f),-42} -> {Convert.ToHexString(code).ToLowerInvariant()}");
                    signed++;
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"  [SKIP] {Path.GetFileName(f),-42} ({ex.Message})");
                }
            }
            Console.WriteLine($"[OK] Total {signed}/{files.Length} .i3Pack ditandatangani.");
            return;
        }
        throw new FileNotFoundException($"Target tidak ditemukan: '{targetPath}'");
    }

    private static void CmdVerifyProt(string targetPath)
    {
        IEnumerable<string> files = File.Exists(targetPath)
            ? [targetPath]
            : Directory.Exists(targetPath)
                ? Directory.GetFiles(targetPath, "*.i3Pack")
                : throw new FileNotFoundException($"Target tidak ditemukan: '{targetPath}'");

        int okCnt = 0, badCnt = 0;
        foreach (string f in files)
        {
            try
            {
                var (stored, calc, ok) = I3PackCrypto.VerifyProtectionCode(f);
                if (ok) okCnt++; else badCnt++;
                Console.WriteLine($"  [{(ok ? "VALID  " : "INVALID")}] {Path.GetFileName(f),-40} stored={Convert.ToHexString(stored).ToLowerInvariant()} calc={Convert.ToHexString(calc).ToLowerInvariant()}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  [SKIP   ] {Path.GetFileName(f),-40} ({ex.Message})");
            }
        }
        Console.WriteLine($"[SUMMARY] Valid={okCnt}, Invalid={badCnt}");
    }

    private static void CmdScanFileList(string gameDir, string? configPack)
    {
        IntegrityScanSummary s = FileListIntegrity.ScanGame(gameDir, configPack);
        Console.WriteLine($"[SCAN] GameDir : {s.GameDir}");
        Console.WriteLine($"[SCAN] Config  : {s.ConfigPackPath}");
        Console.WriteLine($"[SCAN] Packs   : {s.PacksIndexed} | Records: {s.TotalRecords} | Time: {s.ElapsedMs:N0} ms");
        Console.WriteLine($"[SCAN] Match={s.MatchCount}, Mismatch={s.MismatchCount}, Missing={s.MissingCount}");
        foreach (IntegrityCheckItem it in s.Items.Where(x => x.Status != IntegrityStatus.Match))
        {
            Console.WriteLine($"  [{it.Status,-8}] {it.VirtualPath,-62} ({it.SourceLocation}) exp={it.ExpectedMd5} act={it.ActualMd5}");
        }
    }

    private static void CmdRehashFileList(string gameDir, string? configPack)
    {
        var (updated, backup, prot) = FileListIntegrity.AutoRehashConfigPack(gameDir, configPack);
        Console.WriteLine($"[OK] Backup  : {backup}");
        Console.WriteLine($"[OK] Updated : {updated} MD5 record diperbarui di FileList.dat");
        Console.WriteLine($"[OK] ProtCode: {Convert.ToHexString(prot).ToLowerInvariant()} (VALID)");
    }

    private static void PrintUsage()
    {
        Console.WriteLine("""
            Point Blank 3.123 - I3PackStringTool (Unpack / Decode / Encode / Repack / Integrity)

            Pemakaian CLI:
              I3PackStringTool list            <input.i3Pack>
              I3PackStringTool unpack          <input.i3Pack> <workDir> [--raw-only]
              I3PackStringTool decode          <inputFileOrDir> <outputFileOrDir>
              I3PackStringTool encode          <inputFileOrDir> <outputFileOrDir> [utf16|utf8|utf8bom]
              I3PackStringTool repack          <workDir> <output.i3Pack> [--from-raw]
              I3PackStringTool merge           <base.i3Pack> <ref.i3Pack> <output.i3Pack>
              I3PackStringTool sign            <fileOrDir.i3Pack>
              I3PackStringTool verify-prot     <fileOrDir.i3Pack>
              I3PackStringTool scan-filelist   <gameDir> [Config.i3Pack]
              I3PackStringTool rehash-filelist <gameDir> [Config.i3Pack]

            Jalankan tanpa argumen untuk membuka menu interaktif.
            """);
    }
}
