package com.angeshield.security.scanner;

import android.Manifest;
import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.AppOpsManager;
import android.app.admin.DevicePolicyManager;
import android.app.usage.NetworkStats;
import android.app.usage.NetworkStatsManager;
import android.app.usage.UsageStats;
import android.app.usage.UsageStatsManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.InstallSourceInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.content.pm.Signature;
import android.net.ConnectivityManager;
import android.net.TrafficStats;
import android.os.Build;
import android.os.Process;
import android.provider.Settings;
import android.view.accessibility.AccessibilityManager;

import com.angeshield.security.data.SecurityPrefs;
import com.angeshield.security.model.AppRiskInfo;

import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public class ForensicScanner {

    public static class ScanReport {
        public int securityScore;
        public int totalUserApps;
        public int highRiskCount;
        public int sideloadCount;
        public int backdoorOtpCount;
        public int stealthTrafficCount;
        public final List<AppRiskInfo> allUserApps = new ArrayList<>();
        public final List<AppRiskInfo> trafficSuspects = new ArrayList<>();
        public final List<String> newDiffAlerts = new ArrayList<>();
        public String diffSummaryText;
    }

    private static final Set<String> TRUSTED_STORES = new HashSet<>(Arrays.asList(
            "com.android.vending",
            "com.vivo.appstore",
            "com.bbk.appstore",
            "com.sec.android.app.samsungapps",
            "com.xiaomi.market",
            "com.oppo.market",
            "com.heytap.market",
            "com.huawei.appmarket",
            "com.asus.appmarket",
            "com.sonyericsson.updatecenter",
            "com.google.android.feedback"
    ));

    public static boolean hasUsageStatsPermission(Context context) {
        try {
            AppOpsManager appOps = (AppOpsManager) context.getSystemService(Context.APP_OPS_SERVICE);
            if (appOps == null) return false;
            int mode;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                mode = appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS,
                        Process.myUid(), context.getPackageName());
            } else {
                mode = appOps.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS,
                        Process.myUid(), context.getPackageName());
            }
            return mode == AppOpsManager.MODE_ALLOWED;
        } catch (Exception e) {
            return false;
        }
    }

    public static ScanReport scanDevice(Context context, boolean isScheduled) {
        SecurityPrefs prefs = new SecurityPrefs(context);
        PackageManager pm = context.getPackageManager();
        String selfPkg = context.getPackageName();

        Set<String> whitelist = prefs.getWhitelist();
        List<String> blacklistKeywords = prefs.getBlacklistKeywords();
        Map<String, Long> trafficBaseline = prefs.getTrafficBaseline();

        Set<String> enabledAccessibilityPkgs = getEnabledAccessibilityPackages(context);
        Set<String> enabledNotificationPkgs = getEnabledNotificationListenerPackages(context);
        Set<String> enabledAdminPkgs = getEnabledDeviceAdminPackages(context);

        long now = System.currentTimeMillis();
        long dayAgo = now - 24L * 60L * 60L * 1000L;

        Map<String, Long> foregroundUsageMap = queryForegroundUsage24h(context, dayAgo, now);
        Map<Integer, long[]> uidNetworkMap = queryUidNetwork24h(context, dayAgo, now);

        int flags = PackageManager.GET_PERMISSIONS | PackageManager.GET_SERVICES;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            flags |= PackageManager.GET_SIGNING_CERTIFICATES;
        } else {
            flags |= PackageManager.GET_SIGNATURES;
        }

        List<PackageInfo> packages = pm.getInstalledPackages(flags);
        ScanReport report = new ScanReport();

        for (PackageInfo pkgInfo : packages) {
            ApplicationInfo appInfo = pkgInfo.applicationInfo;
            if (appInfo == null) continue;
            if (selfPkg.equals(pkgInfo.packageName)) continue;

            boolean isSystem = (appInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
            boolean isUpdatedSystem = (appInfo.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0;
            if (isSystem && !isUpdatedSystem) {
                continue;
            }

            AppRiskInfo item = new AppRiskInfo();
            item.packageName = pkgInfo.packageName;
            CharSequence labelSeq = appInfo.loadLabel(pm);
            item.appName = labelSeq != null ? labelSeq.toString() : pkgInfo.packageName;
            item.versionName = pkgInfo.versionName != null ? pkgInfo.versionName : "1.0";
            item.versionCode = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                    ? pkgInfo.getLongVersionCode() : pkgInfo.versionCode;
            item.uid = appInfo.uid;
            item.isSystemApp = isSystem;
            item.firstInstallTime = pkgInfo.firstInstallTime;
            item.lastUpdateTime = pkgInfo.lastUpdateTime;
            item.isWhitelisted = whitelist.contains(item.packageName);

            // 1. Install source check
            String installer = resolveInstallerPackage(pm, item.packageName);
            item.installerPackage = installer;
            item.installerLabel = formatInstallerLabel(installer, pm);
            item.isSideloaded = (installer == null || !TRUSTED_STORES.contains(installer));

            // 2. Certificate & Debug signature check
            inspectCertificate(pkgInfo, item);

            // 3. Active system backdoors
            item.hasAccessibilityEnabled = enabledAccessibilityPkgs.contains(item.packageName);
            item.hasNotificationListenerEnabled = enabledNotificationPkgs.contains(item.packageName);
            item.hasDeviceAdminEnabled = enabledAdminPkgs.contains(item.packageName);

            // 4. Declared permissions & services
            inspectPermissionsAndServices(pkgInfo, item);

            // 5. Blacklist keywords
            String lowerName = item.appName.toLowerCase(Locale.ROOT);
            String lowerPkg = item.packageName.toLowerCase(Locale.ROOT);
            for (String kw : blacklistKeywords) {
                String kLower = kw.toLowerCase(Locale.ROOT);
                if (lowerName.contains(kLower) || lowerPkg.contains(kLower)) {
                    item.matchedKeywords.add(kw);
                }
            }

            // 6. Foreground usage & 24h Network upload/download
            Long fgMs = foregroundUsageMap.get(item.packageName);
            item.foregroundTimeMs = fgMs != null ? fgMs : 0L;

            long[] net = uidNetworkMap.get(item.uid);
            if (net != null) {
                item.txBytes24h = net[0];
                item.rxBytes24h = net[1];
            } else {
                long uidTx = TrafficStats.getUidTxBytes(item.uid);
                long uidRx = TrafficStats.getUidRxBytes(item.uid);
                item.txBytes24h = uidTx > 0 ? uidTx : 0L;
                item.rxBytes24h = uidRx > 0 ? uidRx : 0L;
            }

            Long baseTx = trafficBaseline.get(item.packageName);
            if (baseTx != null && item.txBytes24h >= baseTx) {
                item.txDeltaSinceBaseline = item.txBytes24h - baseTx;
            } else {
                item.txDeltaSinceBaseline = 0L;
            }

            // Stealth upload detection: foreground < 60s in 24h yet > 2MB uploaded (or > 512KB since baseline reset)
            boolean minimalForeground = item.foregroundTimeMs < 60_000L;
            if (minimalForeground && (item.txBytes24h > 2L * 1024L * 1024L || item.txDeltaSinceBaseline > 512L * 1024L)) {
                item.isStealthUploadSuspect = true;
            }

            // 7. Compute Behavior Combination Risk Score
            evaluateRiskScore(item);

            report.allUserApps.add(item);
            if (item.txBytes24h > 0 || item.isStealthUploadSuspect) {
                report.trafficSuspects.add(item);
            }
        }

        // Sort main app list by risk score descending
        Collections.sort(report.allUserApps, new Comparator<AppRiskInfo>() {
            @Override
            public int compare(AppRiskInfo a, AppRiskInfo b) {
                int scoreA = a.isWhitelisted ? -1 : a.riskScore;
                int scoreB = b.isWhitelisted ? -1 : b.riskScore;
                if (scoreB != scoreA) return Integer.compare(scoreB, scoreA);
                return Long.compare(b.txBytes24h, a.txBytes24h);
            }
        });

        // Sort stealth traffic ranking: stealth suspects first, then highest upload bytes
        Collections.sort(report.trafficSuspects, new Comparator<AppRiskInfo>() {
            @Override
            public int compare(AppRiskInfo a, AppRiskInfo b) {
                if (a.isStealthUploadSuspect != b.isStealthUploadSuspect) {
                    return a.isStealthUploadSuspect ? -1 : 1;
                }
                if (b.txDeltaSinceBaseline != a.txDeltaSinceBaseline) {
                    return Long.compare(b.txDeltaSinceBaseline, a.txDeltaSinceBaseline);
                }
                return Long.compare(b.txBytes24h, a.txBytes24h);
            }
        });

        int penalty = 0;
        for (AppRiskInfo app : report.allUserApps) {
            report.totalUserApps++;
            if (app.isHighRisk()) {
                report.highRiskCount++;
                penalty += 22;
            } else if (!app.isWhitelisted && app.riskScore >= 25) {
                penalty += 7;
            }
            if (!app.isWhitelisted && app.isSideloaded) {
                report.sideloadCount++;
            }
            if (!app.isWhitelisted && app.hasBackdoorOrOtpRisk()) {
                report.backdoorOtpCount++;
            }
            if (!app.isWhitelisted && app.isStealthUploadSuspect) {
                report.stealthTrafficCount++;
            }
        }

        report.securityScore = Math.max(5, Math.min(100, 100 - penalty));

        // Compare against historical snapshot
        compareAndSaveSnapshot(prefs, report, isScheduled);

        return report;
    }

    private static void evaluateRiskScore(AppRiskInfo item) {
        int score = 0;

        if (!item.matchedKeywords.isEmpty()) {
            score += 35;
            item.riskReasons.add("命中自訂監控關鍵字：" + String.join("、", item.matchedKeywords));
        }

        if (item.hasAccessibilityEnabled) {
            score += 35;
            item.riskReasons.add("【極高危】已啟用系統「無障礙服務」，具備自動點擊與螢幕讀取能力");
        }

        if (item.hasNotificationListenerEnabled) {
            score += 30;
            item.riskReasons.add("【高危】已啟用「通知讀取權」，可直接讀取所有通知欄訊息內容");
        }

        if (item.hasDeviceAdminEnabled) {
            score += 25;
            item.riskReasons.add("【高危】已取得「設備管理員」權限，具備防解除安裝鎖定能力");
        }

        if (item.isSideloaded) {
            score += 18;
            item.riskReasons.add("非透過官方商店安裝（側載來源：" + item.installerLabel + "）");
        }

        if (item.isSideloaded && (item.hasAccessibilityEnabled || item.hasNotificationListenerEnabled || item.requestsSms)) {
            score += 25;
            item.riskReasons.add("【高危組合】外部側載來源 ＋ 具備通知/簡訊攔截或操控權限");
        }

        if (item.requestsSms && (item.requestsOverlay || item.requestsInstallPackages)) {
            score += 15;
            item.riskReasons.add("同時索取簡訊讀取與懸浮視窗/安裝外部套件權限");
        } else if (item.requestsSms) {
            score += 10;
            item.riskReasons.add("索取讀取/接收簡訊權限（可讀取簡訊內容）");
        }

        if (item.requestsOverlay && item.isSideloaded) {
            score += 12;
            item.riskReasons.add("側載程式且具備懸浮視窗覆蓋權限");
        }

        if (item.isDebugSigned) {
            score += 25;
            item.riskReasons.add("使用測試版 Debug 憑證簽章（正規上架軟體不會使用測試簽章）");
        }

        if (item.isCertExpired) {
            score += 10;
            item.riskReasons.add("應用程式簽章憑證已過期");
        }

        if (item.isStealthUploadSuspect) {
            score += 28;
            item.riskReasons.add("【背景上傳異常】近24小時幾乎未開啟（" + formatDuration(item.foregroundTimeMs)
                    + "），背景卻上傳了 " + formatBytes(item.txBytes24h));
        }

        item.riskScore = Math.min(100, score);
    }

    private static void compareAndSaveSnapshot(SecurityPrefs prefs, ScanReport report, boolean isScheduled) {
        JSONObject oldMap = prefs.getSnapshotMap();
        JSONObject newMap = new JSONObject();
        boolean hasOld = oldMap.length() > 0;

        for (AppRiskInfo app : report.allUserApps) {
            try {
                JSONObject entry = new JSONObject();
                entry.put("riskScore", app.riskScore);
                entry.put("acc", app.hasAccessibilityEnabled);
                entry.put("notif", app.hasNotificationListenerEnabled);
                entry.put("admin", app.hasDeviceAdminEnabled);
                entry.put("tx24h", app.txBytes24h);
                newMap.put(app.packageName, entry);

                if (hasOld && !app.isWhitelisted) {
                    if (!oldMap.has(app.packageName)) {
                        if (app.isSideloaded || app.riskScore >= 25) {
                            String alert = "發現新安裝可疑程式【" + app.appName + "】（來源：" + app.installerLabel + "，風險分：" + app.riskScore + "）";
                            report.newDiffAlerts.add(alert);
                        }
                    } else {
                        JSONObject prev = oldMap.getJSONObject(app.packageName);
                        boolean prevAcc = prev.optBoolean("acc", false);
                        boolean prevNotif = prev.optBoolean("notif", false);
                        long prevTx = prev.optLong("tx24h", 0L);

                        if (!prevAcc && app.hasAccessibilityEnabled) {
                            report.newDiffAlerts.add("【" + app.appName + "】新開啟了「無障礙服務」權限！");
                        }
                        if (!prevNotif && app.hasNotificationListenerEnabled) {
                            report.newDiffAlerts.add("【" + app.appName + "】新開啟了「通知讀取權」！");
                        }
                        if (app.foregroundTimeMs < 60_000L && (app.txBytes24h - prevTx) > 5L * 1024L * 1024L) {
                            report.newDiffAlerts.add("【" + app.appName + "】在未開啟狀態下背景上傳暴增 "
                                    + formatBytes(app.txBytes24h - prevTx));
                        }
                    }
                }
            } catch (Exception ignored) {
            }
        }

        prefs.saveSnapshotMap(newMap);
        prefs.setLastScanTime(System.currentTimeMillis());

        String prefix = isScheduled ? "[排程自動巡檢] " : "[手動深度掃描] ";
        if (!hasOld) {
            report.diffSummaryText = "歷史快照比對：已建立全機 " + report.totalUserApps + " 款程式基準快照";
            prefs.appendAuditLog(prefix + "建立初始快照，共掃描 " + report.totalUserApps + " 款程式，高危 " + report.highRiskCount + " 款。");
        } else if (report.newDiffAlerts.isEmpty()) {
            report.diffSummaryText = "歷史快照比對：無新增高危或權限擴張異動";
            if (isScheduled) {
                prefs.appendAuditLog(prefix + "巡檢完成，無新增異常異動（安全指數 " + report.securityScore + " 分）。");
            }
        } else {
            report.diffSummaryText = "⚠️ 偵測到 " + report.newDiffAlerts.size() + " 項新增高危異動！";
            for (String alert : report.newDiffAlerts) {
                prefs.appendAuditLog(prefix + "⚠️ " + alert);
            }
        }
        prefs.setLastDiffSummary(report.diffSummaryText);
    }

    public static void captureTrafficBaselineNow(Context context) {
        SecurityPrefs prefs = new SecurityPrefs(context);
        ScanReport report = scanDevice(context, false);
        Map<String, Long> map = new HashMap<>();
        for (AppRiskInfo app : report.allUserApps) {
            map.put(app.packageName, app.txBytes24h);
        }
        prefs.saveTrafficBaseline(map);
        prefs.appendAuditLog("已重置背景流量基準線，開始監控各程式即時上傳增量。");
    }

    public static String runBankingPreCheck(Context context, boolean clearClipboard) {
        SecurityPrefs prefs = new SecurityPrefs(context);
        PackageManager pm = context.getPackageManager();
        String selfPkg = context.getPackageName();
        Set<String> whitelist = prefs.getWhitelist();

        Set<String> accPkgs = getEnabledAccessibilityPackages(context);
        Set<String> notifPkgs = getEnabledNotificationListenerPackages(context);
        Set<String> adminPkgs = getEnabledDeviceAdminPackages(context);

        List<String> riskyAcc = new ArrayList<>();
        for (String pkg : accPkgs) {
            if (!selfPkg.equals(pkg) && !whitelist.contains(pkg) && !isCorePlatformPackage(pkg)) {
                riskyAcc.add(getAppLabelSafe(pm, pkg) + " (" + pkg + ")");
            }
        }

        List<String> riskyNotif = new ArrayList<>();
        for (String pkg : notifPkgs) {
            if (!selfPkg.equals(pkg) && !whitelist.contains(pkg) && !isCorePlatformPackage(pkg)) {
                riskyNotif.add(getAppLabelSafe(pm, pkg) + " (" + pkg + ")");
            }
        }

        List<String> riskyAdmin = new ArrayList<>();
        for (String pkg : adminPkgs) {
            if (!selfPkg.equals(pkg) && !whitelist.contains(pkg) && !isCorePlatformPackage(pkg)) {
                riskyAdmin.add(getAppLabelSafe(pm, pkg) + " (" + pkg + ")");
            }
        }

        String clipboardStatus;
        if (clearClipboard) {
            boolean cleared = false;
            try {
                ClipboardManager cm = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        cm.clearPrimaryClip();
                    } else {
                        cm.setPrimaryClip(ClipData.newPlainText("", ""));
                    }
                    cleared = true;
                }
            } catch (Exception ignored) {
            }
            clipboardStatus = cleared
                    ? "   • ✅ 已清空系統剪貼簿（不影響後續簡訊 OTP 自動複製）"
                    : "   • 無法存取剪貼簿";
        } else {
            clipboardStatus = "   • 未勾選清空（保留現有剪貼內容）";
        }

        StringBuilder sb = new StringBuilder();
        boolean safe = riskyAcc.isEmpty() && riskyNotif.isEmpty() && riskyAdmin.isEmpty();
        if (safe) {
            sb.append("✅ 【環境安全】目前無未信任程式開啟無障礙、通知監聽或設備管理員權限！\n\n");
        } else {
            sb.append("🚨 【高風險警告】偵測到以下程式正開啟背景監聽或操控權限（若為信任工具可加入白名單）：\n\n");
        }

        sb.append("1. 已啟用無障礙服務（可自動點擊/讀取螢幕）：\n");
        sb.append(riskyAcc.isEmpty() ? "   • 通過（0 個未信任項目）\n" : "   • ⚠️ " + String.join("\n   • ⚠️ ", riskyAcc) + "\n");

        sb.append("\n2. 已啟用通知監聽（可讀取通知欄訊息）：\n");
        sb.append(riskyNotif.isEmpty() ? "   • 通過（0 個未信任項目）\n" : "   • ⚠️ " + String.join("\n   • ⚠️ ", riskyNotif) + "\n");

        sb.append("\n3. 已啟用設備管理員（防解除安裝權限）：\n");
        sb.append(riskyAdmin.isEmpty() ? "   • 通過（0 個未信任項目）\n" : "   • ⚠️ " + String.join("\n   • ⚠️ ", riskyAdmin) + "\n");

        sb.append("\n4. 剪貼簿狀態：\n").append(clipboardStatus);

        prefs.appendAuditLog("執行開啟網銀前安全快篩：" + (safe ? "環境安全" : "發現未信任高權限程式！"));
        return sb.toString();
    }

    public static String buildTextReport(ScanReport report) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault());
        StringBuilder sb = new StringBuilder();
        sb.append("========================================\n");
        sb.append("安哥護盾 (AnGeShield) 全機鑑識報告\n");
        sb.append("掃描時間：").append(sdf.format(new Date())).append("\n");
        sb.append("安全指數：").append(report.securityScore).append(" / 100 分\n");
        sb.append("掃描程式總數：").append(report.totalUserApps).append(" 款\n");
        sb.append("高危權限組合：").append(report.highRiskCount).append(" 款\n");
        sb.append("非商店側載 App：").append(report.sideloadCount).append(" 款\n");
        sb.append("無障礙/通知風險：").append(report.backdoorOtpCount).append(" 款\n");
        sb.append("背景異常上傳流量：").append(report.stealthTrafficCount).append(" 款\n");
        sb.append("========================================\n\n");

        for (AppRiskInfo app : report.allUserApps) {
            if (!app.isAnomaly() && app.txBytes24h < 1024L * 1024L) continue;
            sb.append("【").append(app.appName).append("】(").append(app.packageName).append(")\n");
            sb.append("  風險分數：").append(app.riskScore).append(" 分")
                    .append(app.isWhitelisted ? " [已加白名單]" : "").append("\n");
            sb.append("  安裝來源：").append(app.installerLabel).append("\n");
            sb.append("  近24h前景時間：").append(formatDuration(app.foregroundTimeMs))
                    .append(" ｜ 上傳：").append(formatBytes(app.txBytes24h))
                    .append(" ｜ 下載：").append(formatBytes(app.rxBytes24h)).append("\n");
            for (String r : app.riskReasons) {
                sb.append("  - ").append(r).append("\n");
            }
            sb.append("\n");
        }
        return sb.toString();
    }

    private static Set<String> getEnabledAccessibilityPackages(Context context) {
        Set<String> pkgs = new HashSet<>();
        try {
            AccessibilityManager am = (AccessibilityManager) context.getSystemService(Context.ACCESSIBILITY_SERVICE);
            if (am != null) {
                List<AccessibilityServiceInfo> list = am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
                if (list != null) {
                    for (AccessibilityServiceInfo info : list) {
                        if (info.getResolveInfo() != null && info.getResolveInfo().serviceInfo != null) {
                            pkgs.add(info.getResolveInfo().serviceInfo.packageName);
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return pkgs;
    }

    private static Set<String> getEnabledNotificationListenerPackages(Context context) {
        Set<String> pkgs = new HashSet<>();
        try {
            String flat = Settings.Secure.getString(context.getContentResolver(), "enabled_notification_listeners");
            if (flat != null && !flat.isEmpty()) {
                String[] parts = flat.split(":");
                for (String part : parts) {
                    ComponentName cn = ComponentName.unflattenFromString(part);
                    if (cn != null) {
                        pkgs.add(cn.getPackageName());
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return pkgs;
    }

    private static Set<String> getEnabledDeviceAdminPackages(Context context) {
        Set<String> pkgs = new HashSet<>();
        try {
            DevicePolicyManager dpm = (DevicePolicyManager) context.getSystemService(Context.DEVICE_POLICY_SERVICE);
            if (dpm != null) {
                List<ComponentName> admins = dpm.getActiveAdmins();
                if (admins != null) {
                    for (ComponentName cn : admins) {
                        pkgs.add(cn.getPackageName());
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return pkgs;
    }

    private static Map<String, Long> queryForegroundUsage24h(Context context, long start, long end) {
        Map<String, Long> map = new HashMap<>();
        try {
            UsageStatsManager usm = (UsageStatsManager) context.getSystemService(Context.USAGE_STATS_SERVICE);
            if (usm == null) return map;
            List<UsageStats> stats = usm.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, start, end);
            if (stats != null) {
                for (UsageStats u : stats) {
                    long cur = map.containsKey(u.getPackageName()) ? map.get(u.getPackageName()) : 0L;
                    map.put(u.getPackageName(), cur + u.getTotalTimeInForeground());
                }
            }
        } catch (Exception ignored) {
        }
        return map;
    }

    private static Map<Integer, long[]> queryUidNetwork24h(Context context, long start, long end) {
        Map<Integer, long[]> map = new HashMap<>();
        if (!hasUsageStatsPermission(context)) return map;
        try {
            NetworkStatsManager nsm = (NetworkStatsManager) context.getSystemService(Context.NETWORK_STATS_SERVICE);
            if (nsm == null) return map;
            collectNetworkTypeStats(nsm, ConnectivityManager.TYPE_WIFI, start, end, map);
            collectNetworkTypeStats(nsm, ConnectivityManager.TYPE_MOBILE, start, end, map);
        } catch (Exception ignored) {
        }
        return map;
    }

    private static void collectNetworkTypeStats(NetworkStatsManager nsm, int netType, long start, long end, Map<Integer, long[]> map) {
        NetworkStats stats = null;
        try {
            stats = nsm.querySummary(netType, null, start, end);
            if (stats == null) return;
            NetworkStats.Bucket bucket = new NetworkStats.Bucket();
            while (stats.hasNextBucket()) {
                stats.getNextBucket(bucket);
                int uid = bucket.getUid();
                long[] pair = map.get(uid);
                if (pair == null) {
                    pair = new long[]{0L, 0L};
                    map.put(uid, pair);
                }
                pair[0] += bucket.getTxBytes();
                pair[1] += bucket.getRxBytes();
            }
        } catch (Exception ignored) {
        } finally {
            if (stats != null) {
                try {
                    stats.close();
                } catch (Exception ignored) {
                }
            }
        }
    }

    private static String resolveInstallerPackage(PackageManager pm, String pkgName) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                InstallSourceInfo info = pm.getInstallSourceInfo(pkgName);
                if (info != null) {
                    return info.getInstallingPackageName();
                }
            } else {
                return pm.getInstallerPackageName(pkgName);
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static String formatInstallerLabel(String installerPkg, PackageManager pm) {
        if (installerPkg == null || installerPkg.isEmpty()) {
            return "未知來源 / ADB 側載";
        }
        if ("com.android.vending".equals(installerPkg)) {
            return "Google Play 商店";
        }
        if ("com.google.android.packageinstaller".equals(installerPkg)
                || "com.android.packageinstaller".equals(installerPkg)) {
            return "本機 APK 套件安裝器（側載）";
        }
        if ("com.android.chrome".equals(installerPkg)) {
            return "Chrome 瀏覽器下載安裝（側載）";
        }
        if ("jp.naver.line.android".equals(installerPkg)) {
            return "LINE 傳檔直接安裝（高危側載）";
        }
        return getAppLabelSafe(pm, installerPkg) + " (" + installerPkg + ")";
    }

    private static void inspectCertificate(PackageInfo pkgInfo, AppRiskInfo item) {
        try {
            Signature[] sigs = null;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && pkgInfo.signingInfo != null) {
                sigs = pkgInfo.signingInfo.getApkContentsSigners();
            } else {
                sigs = pkgInfo.signatures;
            }
            if (sigs != null && sigs.length > 0) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                X509Certificate cert = (X509Certificate) cf.generateCertificate(
                        new ByteArrayInputStream(sigs[0].toByteArray()));
                String subject = cert.getSubjectDN() != null ? cert.getSubjectDN().getName() : "";
                item.certSubject = subject;
                if (subject.contains("Android Debug")) {
                    item.isDebugSigned = true;
                }
                try {
                    cert.checkValidity();
                } catch (CertificateExpiredException e) {
                    item.isCertExpired = true;
                }
            }
        } catch (Exception ignored) {
        }
    }

    private static void inspectPermissionsAndServices(PackageInfo pkgInfo, AppRiskInfo item) {
        if (pkgInfo.services != null) {
            for (ServiceInfo si : pkgInfo.services) {
                if ("android.permission.BIND_ACCESSIBILITY_SERVICE".equals(si.permission)) {
                    item.requestsAccessibility = true;
                    item.dangerousPermissions.add("宣告無障礙輔助服務 (BIND_ACCESSIBILITY_SERVICE)");
                }
                if ("android.permission.BIND_NOTIFICATION_LISTENER_SERVICE".equals(si.permission)) {
                    item.requestsNotificationListener = true;
                    item.dangerousPermissions.add("宣告通知欄監聽服務 (BIND_NOTIFICATION_LISTENER_SERVICE)");
                }
            }
        }

        if (pkgInfo.requestedPermissions == null) return;
        for (String perm : pkgInfo.requestedPermissions) {
            if (Manifest.permission.READ_SMS.equals(perm) || Manifest.permission.RECEIVE_SMS.equals(perm)) {
                if (!item.requestsSms) {
                    item.requestsSms = true;
                    item.dangerousPermissions.add("讀取/接收簡訊 (READ/RECEIVE_SMS)");
                }
            } else if (Manifest.permission.SYSTEM_ALERT_WINDOW.equals(perm)) {
                item.requestsOverlay = true;
                item.dangerousPermissions.add("顯示在其他應用程式上層 (懸浮視窗覆蓋)");
            } else if (Manifest.permission.REQUEST_INSTALL_PACKAGES.equals(perm)) {
                item.requestsInstallPackages = true;
                item.dangerousPermissions.add("請求安裝其他未知應用程式 (REQUEST_INSTALL_PACKAGES)");
            } else if (Manifest.permission.RECEIVE_BOOT_COMPLETED.equals(perm)) {
                item.requestsBootCompleted = true;
                item.dangerousPermissions.add("開機自動啟動背景常駐 (RECEIVE_BOOT_COMPLETED)");
            } else if (Manifest.permission.READ_CONTACTS.equals(perm)) {
                item.requestsContacts = true;
                item.dangerousPermissions.add("讀取通訊錄聯絡人 (READ_CONTACTS)");
            } else if (Manifest.permission.READ_CALL_LOG.equals(perm)) {
                item.requestsCallLog = true;
                item.dangerousPermissions.add("讀取通話紀錄 (READ_CALL_LOG)");
            } else if (Manifest.permission.ACCESS_FINE_LOCATION.equals(perm)) {
                item.requestsLocation = true;
                item.dangerousPermissions.add("存取精確 GPS 位置 (ACCESS_FINE_LOCATION)");
            } else if (Manifest.permission.CAMERA.equals(perm) || Manifest.permission.RECORD_AUDIO.equals(perm)) {
                if (!item.requestsCameraMic) {
                    item.requestsCameraMic = true;
                    item.dangerousPermissions.add("存取相機或麥克風錄音 (CAMERA/RECORD_AUDIO)");
                }
            }
        }
    }

    private static boolean isCorePlatformPackage(String pkg) {
        return "android".equals(pkg)
                || "com.android.systemui".equals(pkg)
                || "com.google.android.gms".equals(pkg);
    }

    private static String getAppLabelSafe(PackageManager pm, String pkg) {
        try {
            ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
            return pm.getApplicationLabel(ai).toString();
        } catch (Exception e) {
            return pkg;
        }
    }

    public static String formatBytes(long bytes) {
        if (bytes < 1024L) return bytes + " B";
        double kb = bytes / 1024.0;
        if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb);
        double mb = kb / 1024.0;
        if (mb < 1024.0) return String.format(Locale.US, "%.2f MB", mb);
        double gb = mb / 1024.0;
        return String.format(Locale.US, "%.2f GB", gb);
    }

    public static String formatDuration(long ms) {
        if (ms <= 0L) return "0 分鐘 (未開啟)";
        long totalSec = ms / 1000L;
        if (totalSec < 60L) return totalSec + " 秒";
        long mins = totalSec / 60L;
        if (mins < 60L) return mins + " 分鐘";
        long hours = mins / 60L;
        long remMins = mins % 60L;
        return hours + " 小時 " + remMins + " 分";
    }
}
