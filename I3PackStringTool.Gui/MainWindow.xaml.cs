using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Threading;
using I3PackStringTool.Gui.Core;
using I3PackStringTool.Gui.Helpers;
using I3PackStringTool.Gui.Models;
using Microsoft.Win32;

namespace I3PackStringTool.Gui;

public partial class MainWindow : Window
{
    private readonly ObservableCollection<PackFileViewItem> _explorerItems = [];
    private readonly ObservableCollection<MergeStatItem> _mergeItems = [];
    private readonly ObservableCollection<IntegrityRowItem> _integrityItems = [];
    private readonly ICollectionView _explorerView;
    private readonly ICollectionView _integrityView;

    private readonly ConcurrentQueue<string> _pendingLogs = new();
    private readonly DispatcherTimer _logFlushTimer;

    private PackManifest? _currentManifest;
    private string? _currentPackPath;
    private PackFileViewItem? _selectedItem;
    private bool _suppressEditorChanged;
    private int _lastFindIndex = -1;

    private CancellationTokenSource? _activeCts;
    private bool _isBusy;

    public MainWindow()
    {
        InitializeComponent();

        _explorerView = CollectionViewSource.GetDefaultView(_explorerItems);
        _explorerView.Filter = FilterExplorerItem;
        GridExplorerFiles.ItemsSource = _explorerView;
        GridMergeResults.ItemsSource = _mergeItems;

        _integrityView = CollectionViewSource.GetDefaultView(_integrityItems);
        _integrityView.Filter = FilterIntegrityItem;
        GridIntegrity.ItemsSource = _integrityView;

        AutoDetectDefaultGameDir();

        InitThreadSelector();

        _logFlushTimer = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromMilliseconds(60)
        };
        _logFlushTimer.Tick += (_, _) => FlushLogs();
        _logFlushTimer.Start();

        EnqueueLog($"I3Pack String Studio siap. CPU Cores terdeteksi: {Environment.ProcessorCount}");
    }

    private void Window_SourceInitialized(object? sender, EventArgs e)
    {
        DarkTitleBar.Apply(this);
    }

    private void InitThreadSelector()
    {
        int cores = Math.Max(1, Environment.ProcessorCount);
        CmbThreads.Items.Add(new ComboBoxItem { Content = $"Auto ({cores} Threads)", Tag = cores, IsSelected = true });
        foreach (int n in new[] { 1, 2, 4, 8, 12, 16 })
        {
            if (n < cores)
            {
                CmbThreads.Items.Add(new ComboBoxItem { Content = $"{n} Thread{(n > 1 ? "s" : "")}", Tag = n });
            }
        }
    }

    private int SelectedThreadCount =>
        CmbThreads.SelectedItem is ComboBoxItem { Tag: int t } ? t : Environment.ProcessorCount;

    // -------------------------------------------------------------------------
    // Navigation & Drag-Drop
    // -------------------------------------------------------------------------

    private void Nav_Checked(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        string? tag = (sender as RadioButton)?.Tag?.ToString();
        PanelExplorer.Visibility = tag == "Explorer" ? Visibility.Visible : Visibility.Collapsed;
        PanelUnpack.Visibility = tag == "Unpack" ? Visibility.Visible : Visibility.Collapsed;
        PanelRepack.Visibility = tag == "Repack" ? Visibility.Visible : Visibility.Collapsed;
        PanelCodec.Visibility = tag == "Codec" ? Visibility.Visible : Visibility.Collapsed;
        PanelMerge.Visibility = tag == "Merge" ? Visibility.Visible : Visibility.Collapsed;
        PanelIntegrity.Visibility = tag == "Integrity" ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Window_PreviewDragOver(object sender, DragEventArgs e)
    {
        if (e.Data.GetDataPresent(DataFormats.FileDrop))
        {
            e.Effects = DragDropEffects.Copy;
            e.Handled = true;
        }
    }

    private async void Window_Drop(object sender, DragEventArgs e)
    {
        if (!e.Data.GetDataPresent(DataFormats.FileDrop)) return;
        if (e.Data.GetData(DataFormats.FileDrop) is not string[] paths || paths.Length == 0) return;

        string first = paths[0];
        if (File.Exists(first) && first.EndsWith(".i3Pack", StringComparison.OrdinalIgnoreCase))
        {
            if (NavUnpack.IsChecked == true)
            {
                SetUnpackInput(first);
                return;
            }

            if (NavMerge.IsChecked == true)
            {
                if (string.IsNullOrWhiteSpace(TxtMergeBase.Text))
                {
                    TxtMergeBase.Text = first;
                }
                else
                {
                    TxtMergeRef.Text = first;
                }
                AutoSuggestMergeOutput();
                return;
            }

            NavExplorer.IsChecked = true;
            await LoadPackIntoExplorerAsync(first);
        }
        else if (Directory.Exists(first))
        {
            if (File.Exists(Path.Combine(first, "manifest.json")))
            {
                NavRepack.IsChecked = true;
                TxtRepackWorkDir.Text = first;
            }
            else if (NavCodec.IsChecked == true)
            {
                TxtCodecInput.Text = first;
                if (string.IsNullOrWhiteSpace(TxtCodecOutput.Text))
                {
                    TxtCodecOutput.Text = first.TrimEnd('\\', '/') + (RadCodecDecode.IsChecked == true ? "_utf8" : "_pb");
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Async Task Runner with Cancellation & Throttled Progress
    // -------------------------------------------------------------------------

    private async Task RunBusyAsync(string startStatus, Func<IProgress<WorkProgress>, CancellationToken, Task> work)
    {
        if (_isBusy)
        {
            MessageBox.Show(this, "Masih ada proses yang sedang berjalan. Tunggu selesai atau klik Batalkan.", "Sibuk",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        _isBusy = true;
        _activeCts = new CancellationTokenSource();
        CancellationToken ct = _activeCts.Token;

        SetUiBusyState(true);
        TxtStatus.Text = startStatus;
        BarProgress.Value = 0;
        TxtProgressRight.Text = "0%";

        Stopwatch sw = Stopwatch.StartNew();
        long lastReportTick = 0;
        IProgress<WorkProgress> progress = new Progress<WorkProgress>(p =>
        {
            long now = sw.ElapsedMilliseconds;
            if (p.Completed < p.Total && now - lastReportTick < 35) return;
            lastReportTick = now;

            BarProgress.Value = p.Percentage;
            TxtStatus.Text = p.Status;
            TxtProgressRight.Text = $"{p.Percentage:F0}%  ({sw.ElapsedMilliseconds:N0} ms)";
        });

        try
        {
            await work(progress, ct);
            sw.Stop();
            BarProgress.Value = 100;
            TxtProgressRight.Text = $"100%  ({sw.ElapsedMilliseconds:N0} ms)";
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            TxtStatus.Text = "Proses dibatalkan oleh pengguna.";
            EnqueueLog("[CANCEL] Operasi dibatalkan.");
        }
        catch (Exception ex)
        {
            sw.Stop();
            TxtStatus.Text = $"Error: {ex.Message}";
            EnqueueLog($"[ERROR] {ex.Message}");
            MessageBox.Show(this, ex.Message, "Terjadi Kesalahan", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _activeCts?.Dispose();
            _activeCts = null;
            _isBusy = false;
            SetUiBusyState(false);
        }
    }

    private void SetUiBusyState(bool busy)
    {
        BtnCancelTask.IsEnabled = busy;
        BtnExplorerOpen.IsEnabled = !busy;
        BtnExplorerQuickUnpack.IsEnabled = !busy && _currentManifest != null;
        BtnExplorerSavePack.IsEnabled = !busy && _currentManifest != null;
        BtnRunUnpack.IsEnabled = !busy;
        BtnRunRepack.IsEnabled = !busy;
        BtnRunCodec.IsEnabled = !busy;
        BtnRunMerge.IsEnabled = !busy;
        BtnRunIntegrityScan.IsEnabled = !busy;
        BtnRunAutoRehash.IsEnabled = !busy;
        BtnSignPackSingle.IsEnabled = !busy;
        BtnVerifyPackProt.IsEnabled = !busy;
        CmbThreads.IsEnabled = !busy;
    }

    private void BtnCancelTask_Click(object sender, RoutedEventArgs e)
    {
        _activeCts?.Cancel();
        BtnCancelTask.IsEnabled = false;
    }

    // -------------------------------------------------------------------------
    // Logging
    // -------------------------------------------------------------------------

    private void EnqueueLog(string message)
    {
        _pendingLogs.Enqueue($"[{DateTime.Now:HH:mm:ss.fff}] {message}");
    }

    private void FlushLogs()
    {
        if (_pendingLogs.IsEmpty) return;

        StringBuilder sb = new();
        int batch = 0;
        while (batch < 200 && _pendingLogs.TryDequeue(out string? line))
        {
            sb.AppendLine(line);
            batch++;
        }

        if (sb.Length > 0)
        {
            TxtLog.AppendText(sb.ToString());
            if (TxtLog.Text.Length > 120_000)
            {
                TxtLog.Text = TxtLog.Text[^80_000..];
            }
            TxtLog.ScrollToEnd();
        }
    }

    private void BtnToggleLog_Click(object sender, RoutedEventArgs e)
    {
        bool open = PanelLogDrawer.Visibility != Visibility.Visible;
        PanelLogDrawer.Visibility = open ? Visibility.Visible : Visibility.Collapsed;
        BtnToggleLog.Content = open ? "Log ▼" : "Log ▲";
    }

    private void BtnCopyLog_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrEmpty(TxtLog.Text))
        {
            Clipboard.SetText(TxtLog.Text);
        }
    }

    private void BtnClearLog_Click(object sender, RoutedEventArgs e)
    {
        TxtLog.Clear();
    }

    // -------------------------------------------------------------------------
    // 1. EXPLORER & QUICK EDITOR
    // -------------------------------------------------------------------------

    private bool FilterExplorerItem(object obj)
    {
        if (obj is not PackFileViewItem item) return false;
        string q = TxtExplorerSearch.Text.Trim();
        if (string.IsNullOrEmpty(q)) return true;
        return item.FileName.Contains(q, StringComparison.OrdinalIgnoreCase)
            || item.EncodingLabel.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private void TxtExplorerSearch_TextChanged(object sender, TextChangedEventArgs e)
    {
        _explorerView.Refresh();
    }

    private async void BtnExplorerOpen_Click(object sender, RoutedEventArgs e)
    {
        OpenFileDialog dlg = new()
        {
            Title = "Pilih File .i3Pack",
            Filter = "Point Blank i3Pack (*.i3Pack)|*.i3Pack|All Files (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) == true)
        {
            await LoadPackIntoExplorerAsync(dlg.FileName);
        }
    }

    private async Task LoadPackIntoExplorerAsync(string packPath)
    {
        int threads = SelectedThreadCount;
        Stopwatch sw = Stopwatch.StartNew();

        await RunBusyAsync($"Membuka {Path.GetFileName(packPath)} ({threads} threads)...", async (progress, ct) =>
        {
            EnqueueLog($"[OPEN] Memuat '{packPath}' dengan {threads} thread...");
            var (files, manifest) = await Task.Run(() =>
                I3PackArchive.ReadAllFilesParallel(packPath, threads, progress, ct), ct);
            var (_, _, protOk) = await Task.Run(() => I3PackCrypto.VerifyProtectionCode(packPath), ct);
            sw.Stop();

            _currentPackPath = packPath;
            _currentManifest = manifest;
            _selectedItem = null;

            _explorerItems.Clear();
            foreach (PackFileRecord f in files)
            {
                _explorerItems.Add(new PackFileViewItem(f));
            }

            TxtExplorerSubtitle.Text = packPath;
            StatFileCount.Text = files.Count.ToString("N0");
            StatPfnMask.Text = $"0x{manifest.PfnMask16:X4}";
            StatNodes.Text = manifest.Directories.Count.ToString("N0");
            StatModified.Text = "0";
            StatParseTime.Text = $"{sw.ElapsedMilliseconds:N0} ms";
            StatProtCode.Text = protOk ? "VALID" : "INVALID";
            StatProtCode.Foreground = (System.Windows.Media.Brush)FindResource(protOk ? "SuccessBrush" : "DangerBrush");

            ClearPreview();
            TxtStatus.Text = $"Berhasil memuat {files.Count} file dari {Path.GetFileName(packPath)} dalam {sw.ElapsedMilliseconds:N0} ms (ProtectionCode: {(protOk ? "VALID" : "INVALID")}).";
            EnqueueLog($"[OK] Loaded {files.Count} files | PFN3 Mask=0x{manifest.PfnMask16:X4} | ProtCode={(protOk ? "VALID" : "INVALID")} | {sw.ElapsedMilliseconds:N0} ms");

            if (_explorerItems.Count > 0)
            {
                GridExplorerFiles.SelectedIndex = 0;
            }
        });
    }

    private void ClearPreview()
    {
        _suppressEditorChanged = true;
        TxtPreviewFileName.Text = "Belum ada file dipilih";
        TxtPreviewMeta.Text = "Pilih file dari daftar di kiri untuk melihat atau mengedit kontennya.";
        TxtPreviewEditor.Text = string.Empty;
        TxtPreviewEditor.IsReadOnly = true;
        BtnApplyEdit.IsEnabled = false;
        BtnExportFile.IsEnabled = false;
        BtnReplaceFile.IsEnabled = false;
        BtnFindNext.IsEnabled = false;
        TxtFindMatchInfo.Text = string.Empty;
        _suppressEditorChanged = false;
    }

    private async void GridExplorerFiles_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (GridExplorerFiles.SelectedItem is not PackFileViewItem item)
        {
            _selectedItem = null;
            ClearPreview();
            return;
        }

        _selectedItem = item;
        _lastFindIndex = -1;
        TxtFindMatchInfo.Text = string.Empty;
        BtnExportFile.IsEnabled = true;
        BtnReplaceFile.IsEnabled = true;
        TxtPreviewFileName.Text = item.FileName;

        if (!item.IsText)
        {
            _suppressEditorChanged = true;
            TxtPreviewMeta.Text = $"Binary file | {item.SizeFormatted} | Flags: {item.FlagsHex} | Offset: {item.OffsetHex}";
            TxtPreviewEditor.IsReadOnly = true;
            TxtPreviewEditor.Text = BuildHexPreview(item.Data, maxBytes: 2048);
            BtnApplyEdit.IsEnabled = false;
            BtnFindNext.IsEnabled = false;
            _suppressEditorChanged = false;
            return;
        }

        TxtPreviewMeta.Text = $"Memuat teks ({item.EncodingLabel}, {item.SizeFormatted})...";
        string decoded = await Task.Run(item.GetDecodedText);
        if (_selectedItem != item) return;

        int lineCount = CountLines(decoded);
        _suppressEditorChanged = true;
        TxtPreviewEditor.IsReadOnly = false;
        TxtPreviewEditor.Text = decoded;
        TxtPreviewMeta.Text = $"{item.EncodingLabel} | {item.SizeFormatted} | {lineCount:N0} baris | Flags: {item.FlagsHex} | Offset: {item.OffsetHex}";
        BtnApplyEdit.IsEnabled = false;
        BtnFindNext.IsEnabled = true;
        _suppressEditorChanged = false;
    }

    private void TxtPreviewEditor_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_suppressEditorChanged || _selectedItem is null || !_selectedItem.IsText) return;
        BtnApplyEdit.IsEnabled = true;
    }

    private void BtnApplyEdit_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedItem is null || !_selectedItem.IsText) return;
        string edited = TxtPreviewEditor.Text;
        _selectedItem.ApplyEditedText(edited);
        BtnApplyEdit.IsEnabled = false;
        UpdateModifiedCount();
        TxtPreviewMeta.Text = $"{_selectedItem.EncodingLabel} | {_selectedItem.SizeFormatted} | {CountLines(edited):N0} baris | Modified (belum disimpan ke .i3Pack)";
        TxtStatus.Text = $"Perubahan pada '{_selectedItem.FileName}' diterapkan ke memori. Klik 'Simpan & Repack .i3Pack' untuk menulis file.";
        EnqueueLog($"[EDIT] Applied edits to '{_selectedItem.FileName}' ({_selectedItem.SizeFormatted}).");
    }

    private void UpdateModifiedCount()
    {
        int mod = _explorerItems.Count(x => x.IsModified);
        StatModified.Text = mod.ToString("N0");
    }

    private void TxtFindInFile_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            FindNextInPreview();
            e.Handled = true;
        }
    }

    private void BtnFindNext_Click(object sender, RoutedEventArgs e) => FindNextInPreview();

    private void FindNextInPreview()
    {
        string query = TxtFindInFile.Text;
        string text = TxtPreviewEditor.Text;
        if (string.IsNullOrEmpty(query) || string.IsNullOrEmpty(text))
        {
            TxtFindMatchInfo.Text = string.Empty;
            return;
        }

        int start = (_lastFindIndex >= 0 && _lastFindIndex + query.Length < text.Length)
            ? _lastFindIndex + query.Length
            : 0;

        int idx = text.IndexOf(query, start, StringComparison.OrdinalIgnoreCase);
        if (idx < 0 && start > 0)
        {
            idx = text.IndexOf(query, 0, StringComparison.OrdinalIgnoreCase);
        }

        if (idx >= 0)
        {
            _lastFindIndex = idx;
            TxtPreviewEditor.Focus();
            TxtPreviewEditor.Select(idx, query.Length);
            int lineIdx = TxtPreviewEditor.GetLineIndexFromCharacterIndex(idx);
            TxtPreviewEditor.ScrollToLine(lineIdx);
            TxtFindMatchInfo.Text = $"Baris {lineIdx + 1:N0}";
        }
        else
        {
            _lastFindIndex = -1;
            TxtFindMatchInfo.Text = "Tidak ditemukan";
        }
    }

    private void BtnExportFile_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedItem is null) return;
        SaveFileDialog dlg = new()
        {
            Title = "Export File",
            FileName = _selectedItem.FileName,
            Filter = "All Files (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) != true) return;

        if (_selectedItem.IsText)
        {
            File.WriteAllText(dlg.FileName, _selectedItem.GetDecodedText(), new UTF8Encoding(false));
            EnqueueLog($"[EXPORT] '{_selectedItem.FileName}' diekspor sebagai UTF-8 -> {dlg.FileName}");
        }
        else
        {
            File.WriteAllBytes(dlg.FileName, _selectedItem.Data);
            EnqueueLog($"[EXPORT] '{_selectedItem.FileName}' diekspor sebagai binary -> {dlg.FileName}");
        }

        TxtStatus.Text = $"Export berhasil: {dlg.FileName}";
    }

    private void BtnReplaceFile_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedItem is null) return;
        OpenFileDialog dlg = new()
        {
            Title = $"Pilih file pengganti untuk {_selectedItem.FileName}",
            Filter = "All Files (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) != true) return;

        byte[] inBytes = File.ReadAllBytes(dlg.FileName);
        if (_selectedItem.IsText)
        {
            DetectedEncoding inEnc = StringCodec.DetectEncoding(dlg.FileName, inBytes);
            string text = StringCodec.DecodeToString(inBytes, inEnc == DetectedEncoding.Binary ? DetectedEncoding.Utf8 : inEnc);
            _selectedItem.ApplyEditedText(text);
            _suppressEditorChanged = true;
            TxtPreviewEditor.Text = text;
            BtnApplyEdit.IsEnabled = false;
            _suppressEditorChanged = false;
        }
        else
        {
            _selectedItem.Data = inBytes;
            _selectedItem.IsModified = true;
            TxtPreviewEditor.Text = BuildHexPreview(inBytes, 2048);
        }

        UpdateModifiedCount();
        TxtStatus.Text = $"File '{_selectedItem.FileName}' diganti dari {Path.GetFileName(dlg.FileName)}.";
        EnqueueLog($"[REPLACE] '{_selectedItem.FileName}' <- {dlg.FileName} ({_selectedItem.SizeFormatted})");
    }

    private async void BtnExplorerQuickUnpack_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(_currentPackPath)) return;
        OpenFolderDialog dlg = new() { Title = "Pilih Folder Output Unpack (workDir)" };
        if (dlg.ShowDialog(this) != true) return;

        string pack = _currentPackPath;
        string workDir = dlg.FolderName;
        int threads = SelectedThreadCount;

        await RunBusyAsync("Membongkar arsip...", async (progress, ct) =>
        {
            await Task.Run(() => I3PackArchive.UnpackParallel(pack, workDir, alsoDecodeStrings: true, threads, progress, EnqueueLog, ct), ct);
            TxtStatus.Text = $"Unpack & decode selesai ke: {workDir}";
        });
    }

    private async void BtnExplorerSavePack_Click(object sender, RoutedEventArgs e)
    {
        if (_currentManifest is null || string.IsNullOrEmpty(_currentPackPath)) return;

        // Auto-apply unsaved text changes in current editor
        if (BtnApplyEdit.IsEnabled && _selectedItem is { IsText: true })
        {
            _selectedItem.ApplyEditedText(TxtPreviewEditor.Text);
            BtnApplyEdit.IsEnabled = false;
            UpdateModifiedCount();
        }

        SaveFileDialog dlg = new()
        {
            Title = "Simpan & Repack .i3Pack",
            Filter = "Point Blank i3Pack (*.i3Pack)|*.i3Pack",
            FileName = Path.GetFileNameWithoutExtension(_currentPackPath) + "_edited.i3Pack",
            InitialDirectory = Path.GetDirectoryName(_currentPackPath)
        };
        if (dlg.ShowDialog(this) != true) return;

        string outPath = dlg.FileName;
        int threads = SelectedThreadCount;
        PackManifest manifest = _currentManifest;
        Dictionary<string, byte[]> payloads = _explorerItems.ToDictionary(x => x.FileName, x => x.Data, StringComparer.OrdinalIgnoreCase);

        await RunBusyAsync($"Enkripsi & verifikasi {Path.GetFileName(outPath)}...", async (progress, ct) =>
        {
            await Task.Run(() => I3PackArchive.BuildAndVerifyPackParallel(manifest, payloads, outPath, threads, progress, EnqueueLog, ct), ct);
            foreach (PackFileViewItem it in _explorerItems) it.IsModified = false;
            UpdateModifiedCount();
            TxtStatus.Text = $"Repack & verifikasi 100% LULUS -> {outPath}";
        });
    }

    // -------------------------------------------------------------------------
    // 2. UNPACK & DECODE
    // -------------------------------------------------------------------------

    private void SetUnpackInput(string path)
    {
        TxtUnpackInput.Text = path;
        if (string.IsNullOrWhiteSpace(TxtUnpackWorkDir.Text))
        {
            string dir = Path.GetDirectoryName(path) ?? string.Empty;
            string name = Path.GetFileNameWithoutExtension(path);
            TxtUnpackWorkDir.Text = Path.Combine(dir, name + "_work");
        }
    }

    private void BtnBrowseUnpackInput_Click(object sender, RoutedEventArgs e)
    {
        OpenFileDialog dlg = new()
        {
            Title = "Pilih File .i3Pack",
            Filter = "Point Blank i3Pack (*.i3Pack)|*.i3Pack|All Files (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) == true)
        {
            SetUnpackInput(dlg.FileName);
        }
    }

    private void BtnBrowseUnpackWorkDir_Click(object sender, RoutedEventArgs e)
    {
        OpenFolderDialog dlg = new() { Title = "Pilih Folder Output Kerja (workDir)" };
        if (dlg.ShowDialog(this) == true)
        {
            TxtUnpackWorkDir.Text = dlg.FolderName;
        }
    }

    private async void BtnRunUnpack_Click(object sender, RoutedEventArgs e)
    {
        string packPath = TxtUnpackInput.Text.Trim().Trim('"');
        string workDir = TxtUnpackWorkDir.Text.Trim().Trim('"');
        bool decode = ChkUnpackDecode.IsChecked == true;
        int threads = SelectedThreadCount;

        if (!File.Exists(packPath))
        {
            MessageBox.Show(this, "File input .i3Pack tidak ditemukan.", "Input Invalid", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (string.IsNullOrWhiteSpace(workDir))
        {
            MessageBox.Show(this, "Tentukan folder output kerja (workDir).", "Input Invalid", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        await RunBusyAsync("Membongkar .i3Pack...", async (progress, ct) =>
        {
            PackManifest m = await Task.Run(() =>
                I3PackArchive.UnpackParallel(packPath, workDir, decode, threads, progress, EnqueueLog, ct), ct);
            TxtStatus.Text = $"Unpack selesai! {m.Files.Count} file diekstrak ke {workDir}";
        });
    }

    private void BtnOpenUnpackDir_Click(object sender, RoutedEventArgs e)
    {
        OpenFolderInExplorer(TxtUnpackWorkDir.Text.Trim().Trim('"'));
    }

    // -------------------------------------------------------------------------
    // 3. ENCODE & REPACK
    // -------------------------------------------------------------------------

    private void BtnBrowseRepackWorkDir_Click(object sender, RoutedEventArgs e)
    {
        OpenFolderDialog dlg = new() { Title = "Pilih Folder Kerja (berisi manifest.json)" };
        if (dlg.ShowDialog(this) == true)
        {
            TxtRepackWorkDir.Text = dlg.FolderName;
            if (string.IsNullOrWhiteSpace(TxtRepackOutput.Text))
            {
                string parent = Directory.GetParent(dlg.FolderName)?.FullName ?? dlg.FolderName;
                string name = Path.GetFileName(dlg.FolderName.TrimEnd('\\', '/')).Replace("_work", "");
                TxtRepackOutput.Text = Path.Combine(parent, $"{name}_repacked.i3Pack");
            }
        }
    }

    private void TxtRepackWorkDir_TextChanged(object sender, TextChangedEventArgs e)
    {
        string dir = TxtRepackWorkDir.Text.Trim().Trim('"');
        if (Directory.Exists(dir) && File.Exists(Path.Combine(dir, "manifest.json")))
        {
            try
            {
                PackManifest m = I3PackArchive.ReadManifestJson(dir);
                TxtRepackManifestInfo.Text = $"Manifest valid: {m.SourcePackName} | {m.Files.Count} file | PFN3 Mask 0x{m.PfnMask16:X4} | {m.Directories.Count} node";
                RepackManifestBanner.Visibility = Visibility.Visible;
                return;
            }
            catch
            {
                // Ignore transient typing states
            }
        }
        RepackManifestBanner.Visibility = Visibility.Collapsed;
    }

    private void BtnBrowseRepackOutput_Click(object sender, RoutedEventArgs e)
    {
        SaveFileDialog dlg = new()
        {
            Title = "Simpan Output .i3Pack",
            Filter = "Point Blank i3Pack (*.i3Pack)|*.i3Pack",
            FileName = "Locale_String_repacked.i3Pack"
        };
        if (dlg.ShowDialog(this) == true)
        {
            TxtRepackOutput.Text = dlg.FileName;
        }
    }

    private async void BtnRunRepack_Click(object sender, RoutedEventArgs e)
    {
        string workDir = TxtRepackWorkDir.Text.Trim().Trim('"');
        string outPath = TxtRepackOutput.Text.Trim().Trim('"');
        bool fromDecoded = ChkRepackFromDecoded.IsChecked == true;
        int threads = SelectedThreadCount;

        if (!Directory.Exists(workDir) || !File.Exists(Path.Combine(workDir, "manifest.json")))
        {
            MessageBox.Show(this, "Folder kerja tidak valid atau tidak memiliki manifest.json.", "Input Invalid", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (string.IsNullOrWhiteSpace(outPath))
        {
            MessageBox.Show(this, "Tentukan path output .i3Pack.", "Input Invalid", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        await RunBusyAsync("Meng-encode & repack .i3Pack...", async (progress, ct) =>
        {
            await Task.Run(() =>
                I3PackArchive.RepackFromWorkDirParallel(workDir, outPath, fromDecoded, threads, progress, EnqueueLog, ct), ct);
            long size = new FileInfo(outPath).Length;
            TxtStatus.Text = $"Repack & verifikasi 100% LULUS: {outPath} ({StringCodec.FormatBytes(size)})";
        });
    }

    private void BtnOpenRepackOutputDir_Click(object sender, RoutedEventArgs e)
    {
        string path = TxtRepackOutput.Text.Trim().Trim('"');
        string? dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) OpenFolderInExplorer(dir);
    }

    // -------------------------------------------------------------------------
    // 4. BATCH DECODE / ENCODE
    // -------------------------------------------------------------------------

    private void CodecMode_Changed(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        PanelCodecTargetEnc.Visibility = RadCodecEncode.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
    }

    private void BtnBrowseCodecInputFile_Click(object sender, RoutedEventArgs e)
    {
        OpenFileDialog dlg = new() { Title = "Pilih File Input", Filter = "Text/String Files (*.txt;*.ini)|*.txt;*.ini|All Files (*.*)|*.*" };
        if (dlg.ShowDialog(this) == true) TxtCodecInput.Text = dlg.FileName;
    }

    private void BtnBrowseCodecInputDir_Click(object sender, RoutedEventArgs e)
    {
        OpenFolderDialog dlg = new() { Title = "Pilih Folder Input" };
        if (dlg.ShowDialog(this) == true) TxtCodecInput.Text = dlg.FolderName;
    }

    private void BtnBrowseCodecOutputFile_Click(object sender, RoutedEventArgs e)
    {
        SaveFileDialog dlg = new() { Title = "Pilih File Output", Filter = "Text Files (*.txt)|*.txt|All Files (*.*)|*.*" };
        if (dlg.ShowDialog(this) == true) TxtCodecOutput.Text = dlg.FileName;
    }

    private void BtnBrowseCodecOutputDir_Click(object sender, RoutedEventArgs e)
    {
        OpenFolderDialog dlg = new() { Title = "Pilih Folder Output" };
        if (dlg.ShowDialog(this) == true) TxtCodecOutput.Text = dlg.FolderName;
    }

    private async void BtnRunCodec_Click(object sender, RoutedEventArgs e)
    {
        string inputPath = TxtCodecInput.Text.Trim().Trim('"');
        string outputPath = TxtCodecOutput.Text.Trim().Trim('"');
        bool isDecode = RadCodecDecode.IsChecked == true;
        int threads = SelectedThreadCount;

        DetectedEncoding targetEnc = (CmbCodecEncoding.SelectedItem as ComboBoxItem)?.Tag?.ToString() switch
        {
            "Utf8Bom" => DetectedEncoding.Utf8Bom,
            "Utf8" => DetectedEncoding.Utf8,
            _ => DetectedEncoding.Utf16LeBom
        };

        if (!File.Exists(inputPath) && !Directory.Exists(inputPath))
        {
            MessageBox.Show(this, "File atau folder input tidak ditemukan.", "Input Invalid", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (string.IsNullOrWhiteSpace(outputPath))
        {
            MessageBox.Show(this, "Tentukan file atau folder output.", "Input Invalid", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        await RunBusyAsync(isDecode ? "Batch Decode ke UTF-8..." : $"Batch Encode ke {targetEnc}...", async (progress, ct) =>
        {
            int processed = await Task.Run(() =>
            {
                if (File.Exists(inputPath))
                {
                    if (isDecode)
                    {
                        DetectedEncoding enc = StringCodec.DecodeFileToUtf8(inputPath, outputPath);
                        EnqueueLog($"[DECODE] {Path.GetFileName(inputPath)} ({enc}) -> UTF-8");
                    }
                    else
                    {
                        StringCodec.EncodeFileFromUtf8(inputPath, outputPath, targetEnc);
                        EnqueueLog($"[ENCODE] {Path.GetFileName(inputPath)} -> {targetEnc}");
                    }
                    progress.Report(new WorkProgress(1, 1, Path.GetFileName(inputPath)));
                    return 1;
                }

                Directory.CreateDirectory(outputPath);
                string[] files = Directory.GetFiles(inputPath);
                int done = 0;
                ParallelOptions pOpts = new() { MaxDegreeOfParallelism = threads, CancellationToken = ct };

                Parallel.ForEach(files, pOpts, file =>
                {
                    string name = Path.GetFileName(file);
                    string dst = Path.Combine(outputPath, name);
                    if (isDecode)
                    {
                        DetectedEncoding enc = StringCodec.DecodeFileToUtf8(file, dst);
                        EnqueueLog($"[DECODE] {name} ({enc}) -> UTF-8");
                    }
                    else
                    {
                        DetectedEncoding enc = Path.GetExtension(name).Equals(".txt", StringComparison.OrdinalIgnoreCase)
                            || Path.GetExtension(name).Equals(".ini", StringComparison.OrdinalIgnoreCase)
                            ? targetEnc
                            : DetectedEncoding.Binary;
                        StringCodec.EncodeFileFromUtf8(file, dst, enc);
                        EnqueueLog($"[ENCODE] {name} -> {enc}");
                    }
                    int cur = Interlocked.Increment(ref done);
                    progress.Report(new WorkProgress(cur, files.Length, $"Memproses ({cur}/{files.Length}): {name}"));
                });

                return files.Length;
            }, ct);

            TxtStatus.Text = $"Konversi selesai! Total {processed:N0} file diproses -> {outputPath}";
        });
    }

    // -------------------------------------------------------------------------
    // 5. MERGE LOCALE
    // -------------------------------------------------------------------------

    private void BtnBrowseMergeBase_Click(object sender, RoutedEventArgs e)
    {
        OpenFileDialog dlg = new() { Title = "Pilih Base .i3Pack", Filter = "Point Blank i3Pack (*.i3Pack)|*.i3Pack" };
        if (dlg.ShowDialog(this) == true)
        {
            TxtMergeBase.Text = dlg.FileName;
            AutoSuggestMergeOutput();
        }
    }

    private void BtnBrowseMergeRef_Click(object sender, RoutedEventArgs e)
    {
        OpenFileDialog dlg = new() { Title = "Pilih Reference .i3Pack", Filter = "Point Blank i3Pack (*.i3Pack)|*.i3Pack" };
        if (dlg.ShowDialog(this) == true)
        {
            TxtMergeRef.Text = dlg.FileName;
            AutoSuggestMergeOutput();
        }
    }

    private void BtnBrowseMergeOutput_Click(object sender, RoutedEventArgs e)
    {
        SaveFileDialog dlg = new()
        {
            Title = "Simpan Output Merge .i3Pack",
            Filter = "Point Blank i3Pack (*.i3Pack)|*.i3Pack",
            FileName = "Locale_Merged_String.i3Pack"
        };
        if (dlg.ShowDialog(this) == true) TxtMergeOutput.Text = dlg.FileName;
    }

    private void AutoSuggestMergeOutput()
    {
        if (!string.IsNullOrWhiteSpace(TxtMergeOutput.Text)) return;
        string basePath = TxtMergeBase.Text.Trim().Trim('"');
        if (File.Exists(basePath))
        {
            string dir = Path.GetDirectoryName(basePath) ?? string.Empty;
            string stem = Path.GetFileNameWithoutExtension(basePath);
            TxtMergeOutput.Text = Path.Combine(dir, stem + "_merged.i3Pack");
        }
    }

    private async void BtnRunMerge_Click(object sender, RoutedEventArgs e)
    {
        string basePack = TxtMergeBase.Text.Trim().Trim('"');
        string refPack = TxtMergeRef.Text.Trim().Trim('"');
        string outPack = TxtMergeOutput.Text.Trim().Trim('"');
        int threads = SelectedThreadCount;

        if (!File.Exists(basePack) || !File.Exists(refPack))
        {
            MessageBox.Show(this, "Pastikan file Base dan Reference .i3Pack keduanya valid.", "Input Invalid", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (string.IsNullOrWhiteSpace(outPack))
        {
            MessageBox.Show(this, "Tentukan path file output .i3Pack.", "Input Invalid", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        await RunBusyAsync("Menggabungkan locale .i3Pack...", async (progress, ct) =>
        {
            MergeSummary summary = await Task.Run(() =>
                I3PackArchive.MergeLocaleParallel(basePack, refPack, outPack, threads, progress, EnqueueLog, ct), ct);

            _mergeItems.Clear();
            foreach (MergeFileResult r in summary.Rows)
            {
                _mergeItems.Add(new MergeStatItem(r));
            }

            StatMergeRef.Text = summary.TotalRefMatched.ToString("N0");
            StatMergeFallback.Text = summary.TotalFallback.ToString("N0");
            StatMergeKept.Text = summary.TotalKept.ToString("N0");
            StatMergeSize.Text = StringCodec.FormatBytes(summary.OutputFileBytes);
            TxtStatus.Text = $"Merge & verifikasi 100% LULUS! Output: {summary.OutputPath}";
        });
    }

    // -------------------------------------------------------------------------
    // 6. INTEGRITY & AUTO-REHASH
    // -------------------------------------------------------------------------

    private void AutoDetectDefaultGameDir()
    {
        string[] candidates =
        [
            Directory.GetParent(Directory.GetParent(AppContext.BaseDirectory)?.FullName ?? string.Empty)?.FullName ?? string.Empty,
            @"D:\PointBlank Lotus"
        ];
        foreach (string c in candidates)
        {
            if (!string.IsNullOrWhiteSpace(c) && File.Exists(Path.Combine(c, "Pack", "Config.i3Pack")))
            {
                TxtIntegrityGameDir.Text = c;
                TxtIntegrityConfigPack.Text = Path.Combine(c, "Pack", "Config.i3Pack");
                break;
            }
        }
    }

    private bool FilterIntegrityItem(object obj)
    {
        if (obj is not IntegrityRowItem item) return false;

        string statusFilter = (CmbIntegrityStatus.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "All";
        if (statusFilter == "Mismatch" && item.Status != IntegrityStatus.Mismatch) return false;
        if (statusFilter == "Missing" && item.Status != IntegrityStatus.Missing) return false;
        if (statusFilter == "Match" && item.Status != IntegrityStatus.Match) return false;

        string q = TxtIntegrityFilter.Text.Trim();
        if (string.IsNullOrEmpty(q)) return true;
        return item.VirtualPath.Contains(q, StringComparison.OrdinalIgnoreCase)
            || item.SourceLocation.Contains(q, StringComparison.OrdinalIgnoreCase)
            || item.ExpectedMd5.Contains(q, StringComparison.OrdinalIgnoreCase)
            || item.ActualMd5.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private void TxtIntegrityFilter_TextChanged(object sender, TextChangedEventArgs e) => _integrityView.Refresh();

    private void CmbIntegrityStatus_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (IsLoaded) _integrityView.Refresh();
    }

    private void BtnBrowseIntegrityGameDir_Click(object sender, RoutedEventArgs e)
    {
        OpenFolderDialog dlg = new() { Title = "Pilih Folder Game Point Blank" };
        if (dlg.ShowDialog(this) == true)
        {
            TxtIntegrityGameDir.Text = dlg.FolderName;
            string cfg = Path.Combine(dlg.FolderName, "Pack", "Config.i3Pack");
            if (File.Exists(cfg))
            {
                TxtIntegrityConfigPack.Text = cfg;
            }
        }
    }

    private void BtnBrowseIntegrityConfig_Click(object sender, RoutedEventArgs e)
    {
        OpenFileDialog dlg = new()
        {
            Title = "Pilih Config.i3Pack",
            Filter = "Point Blank Config.i3Pack (*.i3Pack)|*.i3Pack"
        };
        if (dlg.ShowDialog(this) == true)
        {
            TxtIntegrityConfigPack.Text = dlg.FileName;
        }
    }

    private async void BtnRunIntegrityScan_Click(object sender, RoutedEventArgs e)
    {
        string gameDir = TxtIntegrityGameDir.Text.Trim().Trim('"');
        string cfgPack = TxtIntegrityConfigPack.Text.Trim().Trim('"');
        int threads = SelectedThreadCount;

        if (!Directory.Exists(gameDir))
        {
            MessageBox.Show(this, "Folder game tidak ditemukan.", "Input Invalid", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (string.IsNullOrWhiteSpace(cfgPack))
        {
            cfgPack = Path.Combine(gameDir, "Pack", "Config.i3Pack");
            TxtIntegrityConfigPack.Text = cfgPack;
        }
        if (!File.Exists(cfgPack))
        {
            MessageBox.Show(this, $"Config.i3Pack tidak ditemukan di '{cfgPack}'.", "Input Invalid", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        await RunBusyAsync("Memindai integritas FileList.dat lintas seluruh .i3Pack...", async (progress, ct) =>
        {
            IntegrityScanSummary summary = await Task.Run(() =>
                FileListIntegrity.ScanGameIntegrityParallel(gameDir, cfgPack, threads, progress, EnqueueLog, ct), ct);

            ApplyIntegritySummary(summary);
            TxtStatus.Text = $"Scan selesai ({summary.ElapsedMs:N0} ms): Match={summary.MatchCount:N0}, Mismatch={summary.MismatchCount:N0}, Missing={summary.MissingCount:N0}";
        });
    }

    private void ApplyIntegritySummary(IntegrityScanSummary summary)
    {
        _integrityItems.Clear();
        foreach (IntegrityCheckItem it in summary.Items)
        {
            _integrityItems.Add(new IntegrityRowItem(it));
        }

        StatIntTotal.Text = summary.TotalRecords.ToString("N0");
        StatIntMatch.Text = summary.MatchCount.ToString("N0");
        StatIntMismatch.Text = summary.MismatchCount.ToString("N0");
        StatIntMissing.Text = summary.MissingCount.ToString("N0");
        StatIntTime.Text = $"{summary.ElapsedMs:N0} ms";
        _integrityView.Refresh();
    }

    private async void BtnRunAutoRehash_Click(object sender, RoutedEventArgs e)
    {
        string gameDir = TxtIntegrityGameDir.Text.Trim().Trim('"');
        string cfgPack = TxtIntegrityConfigPack.Text.Trim().Trim('"');
        int threads = SelectedThreadCount;

        if (!Directory.Exists(gameDir) || !File.Exists(cfgPack))
        {
            MessageBox.Show(this, "Pastikan Folder Game dan Config.i3Pack keduanya valid.", "Input Invalid", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        MessageBoxResult confirm = MessageBox.Show(
            this,
            $"Tool akan membuat backup '{cfgPack}.bak' (jika belum ada), memperbarui seluruh MD5 yang mismatch di FileList.dat, me-repack Config.i3Pack, dan menandatangani HMAC-MD5 ProtectionCode.\n\nLanjutkan?",
            "Konfirmasi Auto-Rehash Config.i3Pack",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        await RunBusyAsync("Auto-Rehash FileList.dat & Repack Config.i3Pack...", async (progress, ct) =>
        {
            var (updated, backupPath) = await Task.Run(() =>
                FileListIntegrity.AutoRehashConfigPackParallel(gameDir, cfgPack, threads, progress, EnqueueLog, ct), ct);

            IntegrityScanSummary verify = await Task.Run(() =>
                FileListIntegrity.ScanGameIntegrityParallel(gameDir, cfgPack, threads, progress, EnqueueLog, ct), ct);

            ApplyIntegritySummary(verify);
            TxtStatus.Text = $"Auto-Rehash selesai! {updated:N0} hash diperbarui, sisa Mismatch={verify.MismatchCount:N0}. Backup: {Path.GetFileName(backupPath)}";
        });
    }

    private async void BtnSignPackSingle_Click(object sender, RoutedEventArgs e)
    {
        OpenFileDialog dlg = new()
        {
            Title = "Pilih satu atau beberapa .i3Pack untuk ditandatangani (ProtectionCode)",
            Filter = "Point Blank i3Pack (*.i3Pack)|*.i3Pack",
            Multiselect = true
        };
        if (dlg.ShowDialog(this) != true || dlg.FileNames.Length == 0) return;

        string[] files = dlg.FileNames;
        int threads = SelectedThreadCount;

        await RunBusyAsync($"Menandatangani {files.Length} file .i3Pack...", async (progress, ct) =>
        {
            int done = 0;
            await Task.Run(() =>
            {
                Parallel.ForEach(files, new ParallelOptions { MaxDegreeOfParallelism = threads, CancellationToken = ct }, path =>
                {
                    byte[] code = I3PackCrypto.SignPackFile(path);
                    EnqueueLog($"[SIGN] {Path.GetFileName(path)} -> {Convert.ToHexString(code).ToLowerInvariant()}");
                    int cur = Interlocked.Increment(ref done);
                    progress.Report(new WorkProgress(cur, files.Length, $"Sign ({cur}/{files.Length}): {Path.GetFileName(path)}"));
                });
            }, ct);

            TxtStatus.Text = $"Berhasil menandatangani ProtectionCode pada {files.Length} file .i3Pack.";
        });
    }

    private async void BtnVerifyPackProt_Click(object sender, RoutedEventArgs e)
    {
        OpenFileDialog dlg = new()
        {
            Title = "Pilih satu atau beberapa .i3Pack untuk verifikasi ProtectionCode",
            Filter = "Point Blank i3Pack (*.i3Pack)|*.i3Pack",
            Multiselect = true
        };
        if (dlg.ShowDialog(this) != true || dlg.FileNames.Length == 0) return;

        string[] files = dlg.FileNames;
        int threads = SelectedThreadCount;

        await RunBusyAsync($"Memverifikasi ProtectionCode ({files.Length} file)...", async (progress, ct) =>
        {
            int validCnt = 0, invalidCnt = 0, done = 0;
            await Task.Run(() =>
            {
                Parallel.ForEach(files, new ParallelOptions { MaxDegreeOfParallelism = threads, CancellationToken = ct }, path =>
                {
                    var (stored, computed, ok) = I3PackCrypto.VerifyProtectionCode(path);
                    if (ok) Interlocked.Increment(ref validCnt); else Interlocked.Increment(ref invalidCnt);
                    EnqueueLog($"[VERIFY-PROT] {(ok ? "VALID  " : "INVALID")} {Path.GetFileName(path)} stored={Convert.ToHexString(stored).ToLowerInvariant()} calc={Convert.ToHexString(computed).ToLowerInvariant()}");
                    int cur = Interlocked.Increment(ref done);
                    progress.Report(new WorkProgress(cur, files.Length, $"Verifikasi ({cur}/{files.Length}): {Path.GetFileName(path)}"));
                });
            }, ct);

            PanelLogDrawer.Visibility = Visibility.Visible;
            BtnToggleLog.Content = "Log ▼";
            TxtStatus.Text = $"Verifikasi selesai: Valid={validCnt}, Invalid={invalidCnt}.";
        });
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static void OpenFolderInExplorer(string dir)
    {
        if (Directory.Exists(dir))
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{dir}\"") { UseShellExecute = true });
        }
    }

    private static int CountLines(string text)
    {
        if (string.IsNullOrEmpty(text)) return 0;
        int count = 1;
        foreach (char c in text)
        {
            if (c == '\n') count++;
        }
        return count;
    }

    private static string BuildHexPreview(byte[] data, int maxBytes)
    {
        int len = Math.Min(data.Length, maxBytes);
        StringBuilder sb = new(len * 4 + 128);
        sb.AppendLine($"[Binary Preview — menampilkan {len:N0} dari {data.Length:N0} bytes]");
        sb.AppendLine();
        for (int i = 0; i < len; i += 16)
        {
            sb.Append($"{i:X8}  ");
            int row = Math.Min(16, len - i);
            for (int j = 0; j < 16; j++)
            {
                sb.Append(j < row ? $"{data[i + j]:X2} " : "   ");
                if (j == 7) sb.Append(' ');
            }
            sb.Append(" |");
            for (int j = 0; j < row; j++)
            {
                byte b = data[i + j];
                sb.Append(b is >= 32 and <= 126 ? (char)b : '.');
            }
            sb.AppendLine("|");
        }
        return sb.ToString();
    }
}
