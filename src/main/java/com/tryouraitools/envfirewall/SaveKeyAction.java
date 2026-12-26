package com.tryouraitools.envfirewall;

import com.intellij.openapi.actionSystem.ActionUpdateThread;
import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.Messages;
import org.jetbrains.annotations.NotNull;

public final class SaveKeyAction extends AnAction implements DumbAware {

    @Override
    public @NotNull ActionUpdateThread getActionUpdateThread() {
        return ActionUpdateThread.BGT;
    }

    @Override
    public void actionPerformed(@NotNull AnActionEvent e) {
        Project project = e.getProject();
        String input = Messages.showInputDialog(
                project,
                "Paste your Pro Bearer API Key or Creem Checkout ID (ch_...) to store securely in JetBrains PasswordSafe:",
                "Save AI Env Firewall Pro Key",
                Messages.getQuestionIcon()
        );
        if (input == null || input.isBlank()) return;
        FirewallKeyStore.saveKey(input.trim());
        Messages.showInfoMessage(project, "Pro key saved securely in JetBrains PasswordSafe.", "Key Saved");
    }
}
