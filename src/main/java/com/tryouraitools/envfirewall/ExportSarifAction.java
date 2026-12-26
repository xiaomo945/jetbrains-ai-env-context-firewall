package com.tryouraitools.envfirewall;

import com.intellij.openapi.actionSystem.ActionUpdateThread;
import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.progress.ProgressIndicator;
import com.intellij.openapi.progress.ProgressManager;
import com.intellij.openapi.progress.Task;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.project.Project;
import org.jetbrains.annotations.NotNull;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public final class ExportSarifAction extends AnAction implements DumbAware {

    @Override
    public @NotNull ActionUpdateThread getActionUpdateThread() {
        return ActionUpdateThread.BGT;
    }

    @Override
    public void actionPerformed(@NotNull AnActionEvent e) {
        Project project = e.getProject();
        if (project == null || project.getBasePath() == null) return;
        Path root = Path.of(project.getBasePath());

        ProgressManager.getInstance().run(new Task.Backgroundable(project, "Exporting AI Env Firewall SARIF 2.1.0 & Markdown report", false) {
            @Override
            public void run(@NotNull ProgressIndicator indicator) {
                try {
                    EnvContextFirewall.FirewallResult res = EnvContextFirewall.scanWorkspace(root);
                    Path outDir = root.resolve(".ai-env-firewall");
                    Files.createDirectories(outDir);
                    String sarif = EnvContextFirewall.buildSarifJson(res);
                    String md = EnvContextFirewall.buildMarkdownReport(res);
                    Files.writeString(outDir.resolve("report.sarif.json"), sarif, StandardCharsets.UTF_8);
                    Files.writeString(outDir.resolve("firewall-report.md"), md, StandardCharsets.UTF_8);

                    ApplicationManager.getApplication().invokeLater(() ->
                            EnvFirewallToolWindowFactory.updateResults(
                                    project,
                                    "Exported .ai-env-firewall/report.sarif.json & firewall-report.md",
                                    md
                            ));
                } catch (Exception ex) {
                    ApplicationManager.getApplication().invokeLater(() ->
                            EnvFirewallToolWindowFactory.updateResults(project, "Export error: " + ex.getMessage(), ex.toString()));
                }
            }
        });
    }
}
