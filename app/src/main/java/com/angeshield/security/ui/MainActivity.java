package com.angeshield.security.ui;

import android.Manifest;
import android.app.AlertDialog;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.widget.SwitchCompat;
import androidx.core.app.ActivityCompat;
import androidx.core.content.ContextCompat;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.angeshield.security.R;
import com.angeshield.security.data.SecurityPrefs;
import com.angeshield.security.model.AppRiskInfo;
import com.angeshield.security.scanner.ForensicScanner;
import com.angeshield.security.worker.ScanWorker;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends AppCompatActivity implements AppRiskAdapter.AppActionListener {

    private static final String FILTER_ANOMALIES = "ANOMALIES";
    private static final String FILTER_HIGH_RISK = "HIGH_RISK";
    private static final String FILTER_SIDELOAD = "SIDELOAD";
    private static final String FILTER_BACKDOOR = "BACKDOOR";
    private static final String FILTER_TRAFFIC = "TRAFFIC";
    private static final String FILTER_ALL = "ALL";

    private SecurityPrefs prefs;
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private ForensicScanner.ScanReport latestReport;
    private String currentFilter = FILTER_ANOMALIES;

    // Views
    private ScrollView viewDashboard;
    private LinearLayout viewThreatList;
    private ScrollView viewTrafficMonitor;
    private ScrollView viewSettings;

    private TextView tabDashboard, tabThreats, tabTraffic, tabSettings;
    private TextView tvScheduleBadge;

    // Dashboard views
    private LinearLayout layoutPermWarning;
    private TextView tvSecurityScore, tvSecurityStatusTitle, tvLastScanInfo, tvDiffSummary;
    private TextView tvCountHighRisk, tvCountSideload, tvCountBackdoor, tvCountStealthTraffic;
    private Button btnScanNow;
    private CheckBox cbClearClipboardOnPreCheck;

    // Threat List views
    private EditText etSearchApp;
    private TextView tvListStatus;
    private AppRiskAdapter adapter;
    private Button btnFilterAnomalies, btnFilterHighRisk, btnFilterSideload, btnFilterBackdoor, btnFilterTraffic, btnFilterAllApps;

    // Traffic Monitor views
    private TextView tvBaselineTime, tvAuditLogs;
    private LinearLayout layoutTrafficRankingContainer;

    // Settings views
    private SwitchCompat switchAutoSchedule, switchAnomalyNotify;
    private RadioGroup rgScheduleInterval;
    private EditText etNewKeyword;
    private TextView tvBlacklistWords;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        prefs = new SecurityPrefs(this);
        initViews();
        bindEvents();
        loadSettingsState();
        ScanWorker.syncPeriodicSchedule(this);
        requestNotificationPermissionIfNeeded();
        triggerFullScan();
    }

    @Override
    protected void onResume() {
        super.onResume();
        updatePermissionBanner();
    }

    private void initViews() {
        viewDashboard = findViewById(R.id.viewDashboard);
        viewThreatList = findViewById(R.id.viewThreatList);
        viewTrafficMonitor = findViewById(R.id.viewTrafficMonitor);
        viewSettings = findViewById(R.id.viewSettings);

        tabDashboard = findViewById(R.id.tabDashboard);
        tabThreats = findViewById(R.id.tabThreats);
        tabTraffic = findViewById(R.id.tabTraffic);
        tabSettings = findViewById(R.id.tabSettings);
        tvScheduleBadge = findViewById(R.id.tvScheduleBadge);

        layoutPermWarning = findViewById(R.id.layoutPermWarning);
        tvSecurityScore = findViewById(R.id.tvSecurityScore);
        tvSecurityStatusTitle = findViewById(R.id.tvSecurityStatusTitle);
        tvLastScanInfo = findViewById(R.id.tvLastScanInfo);
        tvDiffSummary = findViewById(R.id.tvDiffSummary);
        tvCountHighRisk = findViewById(R.id.tvCountHighRisk);
        tvCountSideload = findViewById(R.id.tvCountSideload);
        tvCountBackdoor = findViewById(R.id.tvCountBackdoor);
        tvCountStealthTraffic = findViewById(R.id.tvCountStealthTraffic);
        btnScanNow = findViewById(R.id.btnScanNow);
        cbClearClipboardOnPreCheck = findViewById(R.id.cbClearClipboardOnPreCheck);

        etSearchApp = findViewById(R.id.etSearchApp);
        tvListStatus = findViewById(R.id.tvListStatus);
        RecyclerView rvApps = findViewById(R.id.rvApps);
        rvApps.setLayoutManager(new LinearLayoutManager(this));
        adapter = new AppRiskAdapter(this, this);
        rvApps.setAdapter(adapter);

        btnFilterAnomalies = findViewById(R.id.btnFilterAnomalies);
        btnFilterHighRisk = findViewById(R.id.btnFilterHighRisk);
        btnFilterSideload = findViewById(R.id.btnFilterSideload);
        btnFilterBackdoor = findViewById(R.id.btnFilterBackdoor);
        btnFilterTraffic = findViewById(R.id.btnFilterTraffic);
        btnFilterAllApps = findViewById(R.id.btnFilterAllApps);

        tvBaselineTime = findViewById(R.id.tvBaselineTime);
        tvAuditLogs = findViewById(R.id.tvAuditLogs);
        layoutTrafficRankingContainer = findViewById(R.id.layoutTrafficRankingContainer);

        switchAutoSchedule = findViewById(R.id.switchAutoSchedule);
        switchAnomalyNotify = findViewById(R.id.switchAnomalyNotify);
        rgScheduleInterval = findViewById(R.id.rgScheduleInterval);
        etNewKeyword = findViewById(R.id.etNewKeyword);
        tvBlacklistWords = findViewById(R.id.tvBlacklistWords);
    }

    private void bindEvents() {
        // Bottom Navigation
        tabDashboard.setOnClickListener(v -> switchTab(0));
        tabThreats.setOnClickListener(v -> switchTab(1));
        tabTraffic.setOnClickListener(v -> switchTab(2));
        tabSettings.setOnClickListener(v -> switchTab(3));

        // Permission banner
        findViewById(R.id.btnGrantUsagePermBanner).setOnClickListener(v -> openUsageAccessSettings());

        // Dashboard stat cards -> jump to filtered list
        findViewById(R.id.cardStatHighRisk).setOnClickListener(v -> {
            switchTab(1);
            applyFilter(FILTER_HIGH_RISK);
        });
        findViewById(R.id.cardStatSideload).setOnClickListener(v -> {
            switchTab(1);
            applyFilter(FILTER_SIDELOAD);
        });
        findViewById(R.id.cardStatBackdoor).setOnClickListener(v -> {
            switchTab(1);
            applyFilter(FILTER_BACKDOOR);
        });
        findViewById(R.id.cardStatStealthTraffic).setOnClickListener(v -> {
            switchTab(1);
            applyFilter(FILTER_TRAFFIC);
        });

        // Dashboard action buttons
        btnScanNow.setOnClickListener(v -> triggerFullScan());
        findViewById(R.id.btnBankingPreCheck).setOnClickListener(v -> showBankingPreCheckDialog());
        findViewById(R.id.btnExportReport).setOnClickListener(v -> exportForensicReport());

        // Filter buttons
        btnFilterAnomalies.setOnClickListener(v -> applyFilter(FILTER_ANOMALIES));
        btnFilterHighRisk.setOnClickListener(v -> applyFilter(FILTER_HIGH_RISK));
        btnFilterSideload.setOnClickListener(v -> applyFilter(FILTER_SIDELOAD));
        btnFilterBackdoor.setOnClickListener(v -> applyFilter(FILTER_BACKDOOR));
        btnFilterTraffic.setOnClickListener(v -> applyFilter(FILTER_TRAFFIC));
        btnFilterAllApps.setOnClickListener(v -> applyFilter(FILTER_ALL));

        etSearchApp.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
                refreshFilteredList();
            }
            @Override
            public void afterTextChanged(Editable s) {}
        });

        // Traffic Monitor buttons
        findViewById(R.id.btnResetTrafficBaseline).setOnClickListener(v -> {
            Toast.makeText(this, "正在建立背景流量新基準線...", Toast.LENGTH_SHORT).show();
            executor.execute(() -> {
                ForensicScanner.captureTrafficBaselineNow(this);
                ForensicScanner.ScanReport report = ForensicScanner.scanDevice(this, false);
                runOnUiThread(() -> {
                    latestReport = report;
                    updateDashboardUI();
                    refreshFilteredList();
                    refreshTrafficAndLogsUI();
                    Toast.makeText(this, "基準線已重置！接下來可即時觀察背景上傳增量", Toast.LENGTH_LONG).show();
                });
            });
        });

        findViewById(R.id.btnRefreshTraffic).setOnClickListener(v -> triggerFullScan());

        findViewById(R.id.btnClearAuditLog).setOnClickListener(v -> {
            prefs.clearAuditLogs();
            refreshTrafficAndLogsUI();
            Toast.makeText(this, "歷史日誌已清除", Toast.LENGTH_SHORT).show();
        });

        // Settings switches & radio
        switchAutoSchedule.setOnCheckedChangeListener((CompoundButton buttonView, boolean isChecked) -> {
            prefs.setScheduleEnabled(isChecked);
            ScanWorker.syncPeriodicSchedule(this);
            updateScheduleBadge();
        });

        switchAnomalyNotify.setOnCheckedChangeListener((CompoundButton buttonView, boolean isChecked) -> {
            prefs.setNotifyAnomalyEnabled(isChecked);
            if (isChecked) requestNotificationPermissionIfNeeded();
        });

        rgScheduleInterval.setOnCheckedChangeListener((group, checkedId) -> {
            int hours = 6;
            if (checkedId == R.id.rbInterval12h) hours = 12;
            else if (checkedId == R.id.rbInterval24h) hours = 24;
            prefs.setIntervalHours(hours);
            ScanWorker.syncPeriodicSchedule(this);
            updateScheduleBadge();
        });

        // System Permission Direct Jump Buttons
        findViewById(R.id.btnOpenAccessibilitySettings).setOnClickListener(v ->
                safeStartActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)));
        findViewById(R.id.btnOpenNotificationListenerSettings).setOnClickListener(v ->
                safeStartActivity(new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)));
        findViewById(R.id.btnOpenUnknownSourcesSettings).setOnClickListener(v -> {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                try {
                    startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES));
                } catch (Exception e) {
                    safeStartActivity(new Intent(Settings.ACTION_SECURITY_SETTINGS));
                }
            } else {
                safeStartActivity(new Intent(Settings.ACTION_SECURITY_SETTINGS));
            }
        });
        findViewById(R.id.btnOpenDeviceAdminSettings).setOnClickListener(v -> {
            try {
                Intent intent = new Intent();
                intent.setComponent(new ComponentName("com.android.settings", "com.android.settings.DeviceAdminSettings"));
                startActivity(intent);
            } catch (Exception e) {
                safeStartActivity(new Intent(Settings.ACTION_SECURITY_SETTINGS));
            }
        });
        findViewById(R.id.btnOpenUsageAccessSettings).setOnClickListener(v -> openUsageAccessSettings());
        findViewById(R.id.btnOpenAppNotificationSettings).setOnClickListener(v -> {
            Intent intent = new Intent();
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                intent.setAction(Settings.ACTION_APP_NOTIFICATION_SETTINGS);
                intent.putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName());
            } else {
                intent.setAction(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
                intent.setData(Uri.parse("package:" + getPackageName()));
            }
            safeStartActivity(intent);
        });

        // Blacklist keyword actions
        findViewById(R.id.btnAddKeyword).setOnClickListener(v -> {
            String kw = etNewKeyword.getText().toString().trim();
            if (kw.isEmpty()) return;
            prefs.addBlacklistKeyword(kw);
            etNewKeyword.setText("");
            refreshKeywordsUI();
            triggerFullScan();
            Toast.makeText(this, "已加入監控關鍵字：" + kw, Toast.LENGTH_SHORT).show();
        });

        findViewById(R.id.btnResetKeywords).setOnClickListener(v -> {
            prefs.resetBlacklistKeywords();
            refreshKeywordsUI();
            triggerFullScan();
            Toast.makeText(this, "已恢復預設關鍵字", Toast.LENGTH_SHORT).show();
        });
    }

    private void switchTab(int index) {
        viewDashboard.setVisibility(index == 0 ? View.VISIBLE : View.GONE);
        viewThreatList.setVisibility(index == 1 ? View.VISIBLE : View.GONE);
        viewTrafficMonitor.setVisibility(index == 2 ? View.VISIBLE : View.GONE);
        viewSettings.setVisibility(index == 3 ? View.VISIBLE : View.GONE);

        int activeColor = ContextCompat.getColor(this, R.color.accent_cyan);
        int inactiveColor = ContextCompat.getColor(this, R.color.text_secondary);

        tabDashboard.setTextColor(index == 0 ? activeColor : inactiveColor);
        tabThreats.setTextColor(index == 1 ? activeColor : inactiveColor);
        tabTraffic.setTextColor(index == 2 ? activeColor : inactiveColor);
        tabSettings.setTextColor(index == 3 ? activeColor : inactiveColor);

        if (index == 2) {
            refreshTrafficAndLogsUI();
        }
    }

    private void triggerFullScan() {
        btnScanNow.setEnabled(false);
        btnScanNow.setText("⏳ 正在進行底層鑑識掃描...");
        executor.execute(() -> {
            ForensicScanner.ScanReport report = ForensicScanner.scanDevice(this, false);
            runOnUiThread(() -> {
                latestReport = report;
                btnScanNow.setEnabled(true);
                btnScanNow.setText("🔍 立即全機深度掃描");
                updateDashboardUI();
                refreshFilteredList();
                refreshTrafficAndLogsUI();
            });
        });
    }

    private void updateDashboardUI() {
        if (latestReport == null) return;
        tvSecurityScore.setText(String.valueOf(latestReport.securityScore));

        if (latestReport.securityScore >= 85) {
            tvSecurityScore.setTextColor(ContextCompat.getColor(this, R.color.safe_emerald));
            tvSecurityStatusTitle.setText("系統防護狀態良好");
        } else if (latestReport.securityScore >= 60) {
            tvSecurityScore.setTextColor(ContextCompat.getColor(this, R.color.warning_amber));
            tvSecurityStatusTitle.setText("發現可疑風險程式，建議檢視");
        } else {
            tvSecurityScore.setTextColor(ContextCompat.getColor(this, R.color.danger_red));
            tvSecurityStatusTitle.setText("⚠️ 警告：偵測到高危權限組合！");
        }

        SimpleDateFormat sdf = new SimpleDateFormat("MM/dd HH:mm:ss", Locale.getDefault());
        tvLastScanInfo.setText("上次掃描：" + sdf.format(new Date()) + "（共掃描 " + latestReport.totalUserApps + " 款程式）");
        tvDiffSummary.setText(latestReport.diffSummaryText);

        tvCountHighRisk.setText(String.valueOf(latestReport.highRiskCount));
        tvCountSideload.setText(String.valueOf(latestReport.sideloadCount));
        tvCountBackdoor.setText(String.valueOf(latestReport.backdoorOtpCount));
        tvCountStealthTraffic.setText(String.valueOf(latestReport.stealthTrafficCount));
    }

    private void applyFilter(String filter) {
        currentFilter = filter;
        int activeBg = ContextCompat.getColor(this, R.color.accent_cyan);
        int inactiveBg = ContextCompat.getColor(this, R.color.bg_surface_alt);
        int activeText = ContextCompat.getColor(this, R.color.bg_obsidian);
        int inactiveText = ContextCompat.getColor(this, R.color.text_primary);

        Button[] btns = {btnFilterAnomalies, btnFilterHighRisk, btnFilterSideload, btnFilterBackdoor, btnFilterTraffic, btnFilterAllApps};
        String[] keys = {FILTER_ANOMALIES, FILTER_HIGH_RISK, FILTER_SIDELOAD, FILTER_BACKDOOR, FILTER_TRAFFIC, FILTER_ALL};
        for (int i = 0; i < btns.length; i++) {
            boolean selected = keys[i].equals(filter);
            btns[i].getBackground().setTint(selected ? activeBg : inactiveBg);
            btns[i].setTextColor(selected ? activeText : inactiveText);
        }
        refreshFilteredList();
    }

    private void refreshFilteredList() {
        if (latestReport == null) return;
        String query = etSearchApp.getText().toString().trim().toLowerCase(Locale.ROOT);
        List<AppRiskInfo> filtered = new ArrayList<>();

        for (AppRiskInfo app : latestReport.allUserApps) {
            if (!query.isEmpty()) {
                boolean matchName = app.appName.toLowerCase(Locale.ROOT).contains(query);
                boolean matchPkg = app.packageName.toLowerCase(Locale.ROOT).contains(query);
                if (!matchName && !matchPkg) continue;
            }

            switch (currentFilter) {
                case FILTER_ANOMALIES:
                    if (app.isAnomaly()) filtered.add(app);
                    break;
                case FILTER_HIGH_RISK:
                    if (app.isHighRisk()) filtered.add(app);
                    break;
                case FILTER_SIDELOAD:
                    if (!app.isWhitelisted && app.isSideloaded) filtered.add(app);
                    break;
                case FILTER_BACKDOOR:
                    if (!app.isWhitelisted && app.hasBackdoorOrOtpRisk()) filtered.add(app);
                    break;
                case FILTER_TRAFFIC:
                    if (!app.isWhitelisted && app.isStealthUploadSuspect) filtered.add(app);
                    break;
                case FILTER_ALL:
                default:
                    filtered.add(app);
                    break;
            }
        }

        adapter.submitList(filtered);
        tvListStatus.setText("顯示 " + filtered.size() + " 個項目（點擊卡片可展開完整權限與白名單操作）");
    }

    private void refreshTrafficAndLogsUI() {
        long baseTime = prefs.getTrafficBaselineTime();
        if (baseTime > 0) {
            SimpleDateFormat sdf = new SimpleDateFormat("MM/dd HH:mm:ss", Locale.getDefault());
            tvBaselineTime.setText("目前基準線建立於：" + sdf.format(new Date(baseTime)));
        } else {
            tvBaselineTime.setText("目前基準線：尚未設定（建議點上方重置以觀察即時增量）");
        }

        layoutTrafficRankingContainer.removeAllViews();
        if (latestReport != null) {
            int maxShow = Math.min(latestReport.trafficSuspects.size(), 25);
            if (maxShow == 0) {
                TextView emptyTv = new TextView(this);
                emptyTv.setText("尚無背景上傳流量紀錄（請確認已開啟「使用情況存取權」）。");
                emptyTv.setTextColor(ContextCompat.getColor(this, R.color.text_secondary));
                emptyTv.setTextSize(12f);
                layoutTrafficRankingContainer.addView(emptyTv);
            } else {
                for (int i = 0; i < maxShow; i++) {
                    AppRiskInfo app = latestReport.trafficSuspects.get(i);
                    TextView row = new TextView(this);
                    String flag = app.isStealthUploadSuspect ? "🚨 [低開啟高上傳] " : "• ";
                    String line = flag + (i + 1) + ". " + app.appName
                            + "\n    近24h上傳：" + ForensicScanner.formatBytes(app.txBytes24h)
                            + (app.txDeltaSinceBaseline > 0 ? "（基準後 +" + ForensicScanner.formatBytes(app.txDeltaSinceBaseline) + "）" : "")
                            + " ｜ 前景使用：" + ForensicScanner.formatDuration(app.foregroundTimeMs);
                    row.setText(line);
                    row.setTextSize(12f);
                    row.setPadding(0, 8, 0, 8);
                    row.setTextColor(ContextCompat.getColor(this,
                            app.isStealthUploadSuspect ? R.color.danger_red : R.color.text_primary));
                    layoutTrafficRankingContainer.addView(row);
                }
            }
        }

        List<String> logs = prefs.getAuditLogs();
        if (logs.isEmpty()) {
            tvAuditLogs.setText("尚無歷史異動紀錄。");
        } else {
            tvAuditLogs.setText(String.join("\n", logs));
        }
    }

    private void loadSettingsState() {
        switchAutoSchedule.setChecked(prefs.isScheduleEnabled());
        switchAnomalyNotify.setChecked(prefs.isNotifyAnomalyEnabled());
        int interval = prefs.getIntervalHours();
        if (interval == 12) rgScheduleInterval.check(R.id.rbInterval12h);
        else if (interval == 24) rgScheduleInterval.check(R.id.rbInterval24h);
        else rgScheduleInterval.check(R.id.rbInterval6h);

        updateScheduleBadge();
        refreshKeywordsUI();
    }

    private void updateScheduleBadge() {
        if (prefs.isScheduleEnabled()) {
            tvScheduleBadge.setText("每 " + prefs.getIntervalHours() + "h 自動巡檢");
            tvScheduleBadge.setTextColor(ContextCompat.getColor(this, R.color.accent_cyan));
        } else {
            tvScheduleBadge.setText("排程已暫停");
            tvScheduleBadge.setTextColor(ContextCompat.getColor(this, R.color.text_muted));
        }
    }

    private void refreshKeywordsUI() {
        List<String> words = prefs.getBlacklistKeywords();
        tvBlacklistWords.setText("目前監控關鍵字（共 " + words.size() + " 組）：\n" + String.join("、", words));
    }

    private void updatePermissionBanner() {
        boolean hasUsage = ForensicScanner.hasUsageStatsPermission(this);
        layoutPermWarning.setVisibility(hasUsage ? View.GONE : View.VISIBLE);
    }

    private void showBankingPreCheckDialog() {
        boolean shouldClearClipboard = cbClearClipboardOnPreCheck.isChecked();
        String result = ForensicScanner.runBankingPreCheck(this, shouldClearClipboard);
        refreshTrafficAndLogsUI();
        new AlertDialog.Builder(this)
                .setTitle("🏦 安哥護盾：網銀前安全快篩結果")
                .setMessage(result)
                .setPositiveButton("我知道了", null)
                .setNeutralButton("前往無障礙總管", (d, w) ->
                        safeStartActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)))
                .show();
    }

    private void exportForensicReport() {
        if (latestReport == null) {
            Toast.makeText(this, "請先執行掃描", Toast.LENGTH_SHORT).show();
            return;
        }
        String text = ForensicScanner.buildTextReport(latestReport);
        Intent sendIntent = new Intent(Intent.ACTION_SEND);
        sendIntent.setType("text/plain");
        sendIntent.putExtra(Intent.EXTRA_SUBJECT, "安哥護盾 (AnGeShield) 全機鑑識報告");
        sendIntent.putExtra(Intent.EXTRA_TEXT, text);
        startActivity(Intent.createChooser(sendIntent, "匯出或分享鑑識報告"));
    }

    private void openUsageAccessSettings() {
        safeStartActivity(new Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS));
    }

    private void safeStartActivity(Intent intent) {
        try {
            startActivity(intent);
        } catch (Exception e) {
            Toast.makeText(this, "此裝置不支援直接開啟該設定頁，請至系統設定手動查看", Toast.LENGTH_SHORT).show();
        }
    }

    private void requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                    != PackageManager.PERMISSION_GRANTED) {
                ActivityCompat.requestPermissions(this,
                        new String[]{Manifest.permission.POST_NOTIFICATIONS}, 3001);
            }
        }
    }

    @Override
    public void onUninstallClick(AppRiskInfo app) {
        Intent intent = new Intent(Intent.ACTION_DELETE);
        intent.setData(Uri.parse("package:" + app.packageName));
        safeStartActivity(intent);
    }

    @Override
    public void onAppInfoClick(AppRiskInfo app) {
        Intent intent = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
        intent.setData(Uri.parse("package:" + app.packageName));
        safeStartActivity(intent);
    }

    @Override
    public void onWhitelistToggleClick(AppRiskInfo app) {
        prefs.toggleWhitelist(app.packageName);
        Toast.makeText(this, app.isWhitelisted ? "已移出信任白名單" : "已加入信任白名單", Toast.LENGTH_SHORT).show();
        triggerFullScan();
    }
}
