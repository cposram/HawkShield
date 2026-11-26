package com.hawkshield.security.worker;

import android.Manifest;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;

import androidx.annotation.NonNull;
import androidx.core.app.NotificationCompat;
import androidx.core.content.ContextCompat;
import androidx.work.ExistingPeriodicWorkPolicy;
import androidx.work.PeriodicWorkRequest;
import androidx.work.WorkManager;
import androidx.work.Worker;
import androidx.work.WorkerParameters;

import com.hawkshield.security.R;
import com.hawkshield.security.data.SecurityPrefs;
import com.hawkshield.security.scanner.ForensicScanner;
import com.hawkshield.security.ui.MainActivity;

import java.util.concurrent.TimeUnit;

public class ScanWorker extends Worker {

    public static final String WORK_NAME = "hawkshield_periodic_scan";
    private static final String CHANNEL_ID = "hawkshield_security_alerts";

    public ScanWorker(@NonNull Context context, @NonNull WorkerParameters params) {
        super(context, params);
    }

    @NonNull
    @Override
    public Result doWork() {
        Context ctx = getApplicationContext();
        SecurityPrefs prefs = new SecurityPrefs(ctx);
        if (!prefs.isScheduleEnabled()) {
            return Result.success();
        }

        ForensicScanner.ScanReport report = ForensicScanner.scanDevice(ctx, true);
        if (prefs.isNotifyAnomalyEnabled() && !report.newDiffAlerts.isEmpty()) {
            sendAnomalyNotification(ctx, report.newDiffAlerts.get(0), report.newDiffAlerts.size());
        }
        return Result.success();
    }

    public static void syncPeriodicSchedule(Context context) {
        SecurityPrefs prefs = new SecurityPrefs(context);
        WorkManager wm = WorkManager.getInstance(context);
        if (!prefs.isScheduleEnabled()) {
            wm.cancelUniqueWork(WORK_NAME);
            return;
        }
        int hours = Math.max(1, prefs.getIntervalHours());
        PeriodicWorkRequest req = new PeriodicWorkRequest.Builder(ScanWorker.class, hours, TimeUnit.HOURS)
                .build();
        wm.enqueueUniquePeriodicWork(WORK_NAME, ExistingPeriodicWorkPolicy.UPDATE, req);
    }

    private void sendAnomalyNotification(Context context, String firstAlert, int totalCount) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS)
                    != PackageManager.PERMISSION_GRANTED) {
                return;
            }
        }

        NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    "?菟溯鞈??曄撣貉郎??,
                    NotificationManager.IMPORTANCE_HIGH
            );
            channel.setDescription("?菜葫?啣?頛擐研??甈??游撐???臬?單??撣豢??澆霅血");
            nm.createNotificationChannel(channel);
        }

        Intent intent = new Intent(context, MainActivity.class);
        intent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pi = PendingIntent.getActivity(
                context,
                1001,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        String title = totalCount > 1
                ? "?? ?菜葫??" + totalCount + " ??摰撣貊??"
                : "?? ?菟溯鞈??曄?曉??撘??";

        NotificationCompat.Builder builder = new NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_launcher_foreground)
                .setContentTitle(title)
                .setContentText(firstAlert)
                .setStyle(new NotificationCompat.BigTextStyle().bigText(firstAlert))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setAutoCancel(true)
                .setContentIntent(pi);

        nm.notify(2026, builder.build());
    }
}