# OpenClaw Antivirus Skill 🛡️

**🔰Этот антивирус придуман создателем канала https://t.me/AI_unstoppable. Там есть еще много чего интересного для вас**

Security pre-install scanner for third-party OpenClaw skills.

## What it does
- Scans skill folders / `.zip` / `.skill` packages for risky patterns:
  - RCE chains (`curl|wget | bash`)
  - obfuscation (`base64 decode + execute`)
  - exfiltration patterns
  - unsafe execution primitives
  - suspicious privilege usage
- Returns risk level + recommendation:
  - `minimal/low` → allow with caution
  - `medium` → manual review + explicit confirmation
  - `high/critical` → block by default

## Install
Copy the `antivirus/` folder into your OpenClaw workspace `skills/` directory.

## Usage
```bash
python3 skills/antivirus/scripts/scan_skill.py <path-to-skill-or-package> --pretty
```

## Package
Prebuilt package is in `dist/`.
