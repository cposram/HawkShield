package com.hawkshield.security.ui;

import android.content.Context;
import android.content.pm.PackageManager;
import android.graphics.drawable.Drawable;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.core.content.ContextCompat;
import androidx.recyclerview.widget.RecyclerView;

import com.hawkshield.security.R;
import com.hawkshield.security.model.AppRiskInfo;
import com.hawkshield.security.scanner.ForensicScanner;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

public class AppRiskAdapter extends RecyclerView.Adapter<AppRiskAdapter.ViewHolder> {

    public interface AppActionListener {
        void onUninstallClick(AppRiskInfo app);
        void onAppInfoClick(AppRiskInfo app);
        void onWhitelistToggleClick(AppRiskInfo app);
    }

    private final Context context;
    private final PackageManager pm;
    private final AppActionListener listener;
    private final List<AppRiskInfo> items = new ArrayList<>();
    private final SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault());

    public AppRiskAdapter(Context context, AppActionListener listener) {
        this.context = context;
        this.pm = context.getPackageManager();
        this.listener = listener;
    }

    public void submitList(List<AppRiskInfo> newList) {
        items.clear();
        items.addAll(newList);
        notifyDataSetChanged();
    }

    @NonNull
    @Override
    public ViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        View view = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_app_risk, parent, false);
        return new ViewHolder(view);
    }

    @Override
    public void onBindViewHolder(@NonNull ViewHolder holder, int position) {
        AppRiskInfo app = items.get(position);
        holder.tvAppName.setText(app.appName);
        holder.tvPackageName.setText(app.packageName + " (v" + app.versionName + ")");

        try {
            Drawable icon = pm.getApplicationIcon(app.packageName);
            holder.ivAppIcon.setImageDrawable(icon);
        } catch (Exception e) {
            holder.ivAppIcon.setImageResource(R.drawable.ic_launcher_foreground);
        }

        if (app.isWhitelisted) {
            holder.cardRoot.setBackgroundResource(R.drawable.bg_card_dark);
            holder.tvRiskBadge.setText("撌脖縑隞餌?");
            holder.tvRiskBadge.setTextColor(ContextCompat.getColor(context, R.color.safe_emerald));
        } else if (app.isHighRisk()) {
            holder.cardRoot.setBackgroundResource(R.drawable.bg_card_alert_red);
            holder.tvRiskBadge.setText("擃 " + app.riskScore + "??);
            holder.tvRiskBadge.setTextColor(ContextCompat.getColor(context, R.color.danger_red));
        } else if (app.riskScore >= 25 || app.isStealthUploadSuspect) {
            holder.cardRoot.setBackgroundResource(R.drawable.bg_card_alert_amber);
            holder.tvRiskBadge.setText("?舐? " + app.riskScore + "??);
            holder.tvRiskBadge.setTextColor(ContextCompat.getColor(context, R.color.warning_amber));
        } else {
            holder.cardRoot.setBackgroundResource(R.drawable.bg_card_dark);
            holder.tvRiskBadge.setText("雿◢??" + app.riskScore + "??);
            holder.tvRiskBadge.setTextColor(ContextCompat.getColor(context, R.color.safe_emerald));
        }

        String quick = "靘?嚗? + app.installerLabel
                + "\n餈?4h?嚗? + ForensicScanner.formatDuration(app.foregroundTimeMs)
                + " 嚚?銝嚗? + ForensicScanner.formatBytes(app.txBytes24h);
        holder.tvQuickSummary.setText(quick);

        if (app.riskReasons.isEmpty()) {
            holder.tvRiskReasonsSummary.setText("???芰?曄撣豢擐祉??敺?);
            holder.tvRiskReasonsSummary.setTextColor(ContextCompat.getColor(context, R.color.text_muted));
        } else {
            StringBuilder rb = new StringBuilder();
            for (String reason : app.riskReasons) {
                rb.append("??").append(reason).append("\n");
            }
            holder.tvRiskReasonsSummary.setText(rb.toString().trim());
            holder.tvRiskReasonsSummary.setTextColor(ContextCompat.getColor(context, R.color.warning_amber));
        }

        holder.layoutDetails.setVisibility(app.isExpanded ? View.VISIBLE : View.GONE);
        if (app.isExpanded) {
            StringBuilder detail = new StringBuilder();
            detail.append("??擐活摰???嚗?).append(sdf.format(new Date(app.firstInstallTime))).append("\n");
            detail.append("???敺?唳???").append(sdf.format(new Date(app.lastUpdateTime))).append("\n");
            detail.append("??餈?4h銝?瘚?嚗?).append(ForensicScanner.formatBytes(app.rxBytes24h)).append("\n");
            if (app.txDeltaSinceBaseline > 0) {
                detail.append("???箸?蝺??啣?銝嚗?).append(ForensicScanner.formatBytes(app.txDeltaSinceBaseline)).append("\n");
            }
            detail.append("???⊿?蝷?????").append(app.hasAccessibilityEnabled ? "?? 撌脣??? : "?芸???).append("\n");
            detail.append("???霈?????").append(app.hasNotificationListenerEnabled ? "?? 撌脣??? : "?芸???).append("\n");
            detail.append("??閮剖?蝞∠??∠???").append(app.hasDeviceAdminEnabled ? "?? 撌脣??? : "?芸???).append("\n");
            if (app.certSubject != null && !app.certSubject.isEmpty()) {
                detail.append("??蝪賜???嚗?).append(app.certSubject).append("\n");
            }
            if (!app.dangerousPermissions.isEmpty()) {
                detail.append("\n?恐????甈??n");
                for (String p : app.dangerousPermissions) {
                    detail.append("  - ").append(p).append("\n");
                }
            }
            holder.tvFullForensicDetails.setText(detail.toString().trim());
        }

        holder.btnWhitelistToggle.setText(app.isWhitelisted ? "??蝘餃?賢??? : "??靽∩遙?賢???);

        holder.cardRoot.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                app.isExpanded = !app.isExpanded;
                notifyItemChanged(holder.getAdapterPosition());
            }
        });

        holder.btnUninstallApp.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                listener.onUninstallClick(app);
            }
        });

        holder.btnAppInfo.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                listener.onAppInfoClick(app);
            }
        });

        holder.btnWhitelistToggle.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                listener.onWhitelistToggleClick(app);
            }
        });
    }

    @Override
    public int getItemCount() {
        return items.size();
    }

    static class ViewHolder extends RecyclerView.ViewHolder {
        LinearLayout cardRoot;
        ImageView ivAppIcon;
        TextView tvAppName;
        TextView tvPackageName;
        TextView tvRiskBadge;
        TextView tvQuickSummary;
        TextView tvRiskReasonsSummary;
        LinearLayout layoutDetails;
        TextView tvFullForensicDetails;
        Button btnUninstallApp;
        Button btnAppInfo;
        Button btnWhitelistToggle;

        ViewHolder(@NonNull View itemView) {
            super(itemView);
            cardRoot = itemView.findViewById(R.id.cardRoot);
            ivAppIcon = itemView.findViewById(R.id.ivAppIcon);
            tvAppName = itemView.findViewById(R.id.tvAppName);
            tvPackageName = itemView.findViewById(R.id.tvPackageName);
            tvRiskBadge = itemView.findViewById(R.id.tvRiskBadge);
            tvQuickSummary = itemView.findViewById(R.id.tvQuickSummary);
            tvRiskReasonsSummary = itemView.findViewById(R.id.tvRiskReasonsSummary);
            layoutDetails = itemView.findViewById(R.id.layoutDetails);
            tvFullForensicDetails = itemView.findViewById(R.id.tvFullForensicDetails);
            btnUninstallApp = itemView.findViewById(R.id.btnUninstallApp);
            btnAppInfo = itemView.findViewById(R.id.btnAppInfo);
            btnWhitelistToggle = itemView.findViewById(R.id.btnWhitelistToggle);
        }
    }
}