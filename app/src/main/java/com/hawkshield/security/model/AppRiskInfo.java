package com.hawkshield.security.model;

import java.util.ArrayList;
import java.util.List;

public class AppRiskInfo {
    public String packageName;
    public String appName;
    public String versionName;
    public long versionCode;
    public int uid;
    public boolean isSystemApp;

    public long firstInstallTime;
    public long lastUpdateTime;

    public String installerPackage;
    public String installerLabel;
    public boolean isSideloaded;

    public boolean isDebugSigned;
    public boolean isCertExpired;
    public String certSubject;

    public boolean hasAccessibilityEnabled;
    public boolean hasNotificationListenerEnabled;
    public boolean hasDeviceAdminEnabled;

    public boolean requestsAccessibility;
    public boolean requestsNotificationListener;
    public boolean requestsSms;
    public boolean requestsOverlay;
    public boolean requestsInstallPackages;
    public boolean requestsBootCompleted;
    public boolean requestsContacts;
    public boolean requestsCallLog;
    public boolean requestsLocation;
    public boolean requestsCameraMic;

    public long foregroundTimeMs;
    public long txBytes24h;
    public long rxBytes24h;
    public long txDeltaSinceBaseline;
    public boolean isStealthUploadSuspect;

    public int riskScore;
    public boolean isWhitelisted;
    public boolean isExpanded;

    public final List<String> riskReasons = new ArrayList<>();
    public final List<String> dangerousPermissions = new ArrayList<>();
    public final List<String> matchedKeywords = new ArrayList<>();

    public boolean isHighRisk() {
        return !isWhitelisted && riskScore >= 50;
    }

    public boolean isAnomaly() {
        return !isWhitelisted && (riskScore >= 25 || isSideloaded || hasAccessibilityEnabled
                || hasNotificationListenerEnabled || hasDeviceAdminEnabled || isStealthUploadSuspect);
    }

    public boolean hasBackdoorOrOtpRisk() {
        return hasAccessibilityEnabled || hasNotificationListenerEnabled || hasDeviceAdminEnabled
                || requestsAccessibility || requestsNotificationListener || requestsSms || requestsOverlay;
    }
}