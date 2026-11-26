package com.hawkshield.security.data;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public class SecurityPrefs {
    private static final String PREF_NAME = "hawkshield_prefs";
    private static final String KEY_WHITELIST = "whitelist_pkgs";
    private static final String KEY_KEYWORDS = "blacklist_keywords";
    private static final String KEY_SCHEDULE_ENABLED = "schedule_enabled";
    private static final String KEY_INTERVAL_HOURS = "interval_hours";
    private static final String KEY_NOTIFY_ANOMALY = "notify_anomaly";
    private static final String KEY_SNAPSHOT_JSON = "snapshot_json";
    private static final String KEY_AUDIT_LOGS = "audit_logs";
    private static final String KEY_LAST_SCAN_TIME = "last_scan_time";
    private static final String KEY_LAST_DIFF_SUMMARY = "last_diff_summary";
    private static final String KEY_TRAFFIC_BASELINE = "traffic_baseline_json";
    private static final String KEY_TRAFFIC_BASELINE_TIME = "traffic_baseline_time";

    private static final List<String> DEFAULT_KEYWORDS = Arrays.asList(
            "huangguo", "暺?", "暺?", "蝝?", "蝥Ｘ?", "餈賢?", "??",
            "?祥敶梯?", "憡???, "??", "蝝", "憌", "?垢?批", "餈??批",
            "撅??曹澈", "?Ｗ??曹澈", "憭?"
    );

    private final SharedPreferences prefs;

    public SecurityPrefs(Context context) {
        this.prefs = context.getApplicationContext().getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
    }

    public Set<String> getWhitelist() {
        return new HashSet<>(prefs.getStringSet(KEY_WHITELIST, new HashSet<>()));
    }

    public void toggleWhitelist(String packageName) {
        Set<String> set = getWhitelist();
        if (set.contains(packageName)) {
            set.remove(packageName);
        } else {
            set.add(packageName);
        }
        prefs.edit().putStringSet(KEY_WHITELIST, set).apply();
    }

    public List<String> getBlacklistKeywords() {
        Set<String> saved = prefs.getStringSet(KEY_KEYWORDS, null);
        if (saved == null) {
            return new ArrayList<>(DEFAULT_KEYWORDS);
        }
        return new ArrayList<>(saved);
    }

    public void addBlacklistKeyword(String word) {
        if (word == null) return;
        String trimmed = word.trim();
        if (trimmed.isEmpty()) return;
        Set<String> set = new HashSet<>(getBlacklistKeywords());
        set.add(trimmed);
        prefs.edit().putStringSet(KEY_KEYWORDS, set).apply();
    }

    public void resetBlacklistKeywords() {
        prefs.edit().putStringSet(KEY_KEYWORDS, new HashSet<>(DEFAULT_KEYWORDS)).apply();
    }

    public boolean isScheduleEnabled() {
        return prefs.getBoolean(KEY_SCHEDULE_ENABLED, true);
    }

    public void setScheduleEnabled(boolean enabled) {
        prefs.edit().putBoolean(KEY_SCHEDULE_ENABLED, enabled).apply();
    }

    public int getIntervalHours() {
        return prefs.getInt(KEY_INTERVAL_HOURS, 6);
    }

    public void setIntervalHours(int hours) {
        prefs.edit().putInt(KEY_INTERVAL_HOURS, hours).apply();
    }

    public boolean isNotifyAnomalyEnabled() {
        return prefs.getBoolean(KEY_NOTIFY_ANOMALY, true);
    }

    public void setNotifyAnomalyEnabled(boolean enabled) {
        prefs.edit().putBoolean(KEY_NOTIFY_ANOMALY, enabled).apply();
    }

    public long getLastScanTime() {
        return prefs.getLong(KEY_LAST_SCAN_TIME, 0L);
    }

    public void setLastScanTime(long ts) {
        prefs.edit().putLong(KEY_LAST_SCAN_TIME, ts).apply();
    }

    public String getLastDiffSummary() {
        return prefs.getString(KEY_LAST_DIFF_SUMMARY, "甇瑕敹怎瘥?嚗??芸遣蝡皞?);
    }

    public void setLastDiffSummary(String summary) {
        prefs.edit().putString(KEY_LAST_DIFF_SUMMARY, summary).apply();
    }

    public JSONObject getSnapshotMap() {
        String raw = prefs.getString(KEY_SNAPSHOT_JSON, "{}");
        try {
            return new JSONObject(raw);
        } catch (Exception e) {
            return new JSONObject();
        }
    }

    public void saveSnapshotMap(JSONObject map) {
        prefs.edit().putString(KEY_SNAPSHOT_JSON, map.toString()).apply();
    }

    public Map<String, Long> getTrafficBaseline() {
        Map<String, Long> result = new HashMap<>();
        String raw = prefs.getString(KEY_TRAFFIC_BASELINE, "{}");
        try {
            JSONObject obj = new JSONObject(raw);
            Iterator<String> keys = obj.keys();
            while (keys.hasNext()) {
                String k = keys.next();
                result.put(k, obj.optLong(k, 0L));
            }
        } catch (Exception ignored) {
        }
        return result;
    }

    public void saveTrafficBaseline(Map<String, Long> baselineMap) {
        JSONObject obj = new JSONObject();
        try {
            for (Map.Entry<String, Long> entry : baselineMap.entrySet()) {
                obj.put(entry.getKey(), entry.getValue());
            }
        } catch (Exception ignored) {
        }
        prefs.edit()
                .putString(KEY_TRAFFIC_BASELINE, obj.toString())
                .putLong(KEY_TRAFFIC_BASELINE_TIME, System.currentTimeMillis())
                .apply();
    }

    public long getTrafficBaselineTime() {
        return prefs.getLong(KEY_TRAFFIC_BASELINE_TIME, 0L);
    }

    public void appendAuditLog(String message) {
        String ts = new SimpleDateFormat("MM/dd HH:mm:ss", Locale.getDefault()).format(new Date());
        String line = "[" + ts + "] " + message;
        try {
            JSONArray arr = new JSONArray(prefs.getString(KEY_AUDIT_LOGS, "[]"));
            JSONArray updated = new JSONArray();
            updated.put(line);
            int max = Math.min(arr.length(), 80);
            for (int i = 0; i < max; i++) {
                updated.put(arr.getString(i));
            }
            prefs.edit().putString(KEY_AUDIT_LOGS, updated.toString()).apply();
        } catch (Exception ignored) {
        }
    }

    public List<String> getAuditLogs() {
        List<String> list = new ArrayList<>();
        try {
            JSONArray arr = new JSONArray(prefs.getString(KEY_AUDIT_LOGS, "[]"));
            for (int i = 0; i < arr.length(); i++) {
                list.add(arr.getString(i));
            }
        } catch (Exception ignored) {
        }
        return list;
    }

    public void clearAuditLogs() {
        prefs.edit().putString(KEY_AUDIT_LOGS, "[]").apply();
    }
}