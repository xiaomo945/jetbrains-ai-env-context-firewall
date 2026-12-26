package com.tryouraitools.envfirewall;

import com.intellij.credentialStore.CredentialAttributes;
import com.intellij.credentialStore.Credentials;
import com.intellij.ide.passwordSafe.PasswordSafe;

public final class FirewallKeyStore {

    private static final CredentialAttributes ATTR =
            new CredentialAttributes("com.tryouraitools.envfirewall.ProApiKey", "pro_api_key");

    private FirewallKeyStore() {}

    public static void saveKey(String key) {
        if (key == null || key.isBlank()) {
            PasswordSafe.getInstance().set(ATTR, null);
        } else {
            PasswordSafe.getInstance().set(ATTR, new Credentials("pro_api_key", key.trim()));
        }
    }

    public static String loadKey() {
        return PasswordSafe.getInstance().getPassword(ATTR);
    }
}
