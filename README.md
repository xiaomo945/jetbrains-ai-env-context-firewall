# AI Env & Context Firewall for JetBrains IDEs

Protect **IntelliJ IDEA, PyCharm, WebStorm, GoLand, Rider, and JetBrains Junie** workspaces (`2024.1+`, `since-build="241"`) from silent **`.env` secret leaks** and **poisoned `.cursorrules` / `CLAUDE.md` / `.junie/guidelines.md` prompt injections** (100% local zero-upload). Company card friendly: instant Creem PDF/VAT receipt for 60-second expense reimbursement.

> **100% Local Zero-Upload Firewall + Optional Pro/Team Packs:**
> - **VibeCheck & AI Security Web Audit**: [tryouraitools.com/tools/vibecheck-rls-claude-audit/](https://tryouraitools.com/tools/vibecheck-rls-claude-audit/?utm_source=jetbrains&utm_medium=marketplace&utm_campaign=ai_env_firewall_jb)
> - **30-Day Starter Pass ($9 one-time for 30 days, no auto-renew)**: [Get $9 Starter Pass via Creem](https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx)
> - **90-Day Team Pass ($49 one-time, 5 devs)**: [Get $49 Team Pass (90d) via Creem](https://www.creem.io/product/prod_1CENIyBiLdpYRZkObnGTce)
> - **Key Claim & mcp.json**: https://secops-api.tryouraitools.com/claim
> - **Privacy Policy**: [tryouraitools.com/privacy](https://tryouraitools.com/privacy)

## Build & Verify
```bash
gradle test buildPlugin verifyPlugin
```

## Companion IDE Editions

- **VS Code Marketplace**: [Install flyinghippo.ai-env-context-firewall](https://marketplace.visualstudio.com/items?itemName=flyinghippo.ai-env-context-firewall)
- **Open VSX (Cursor / Windsurf / VSCodium)**: [Install flyinghippo.ai-env-context-firewall](https://open-vsx.org/extension/flyinghippo/ai-env-context-firewall)
