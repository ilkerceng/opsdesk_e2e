"""Agent permission matrix: decision, rationale and the REAL control behind each decision.

Each control has a ``kind`` that says how much it can be trusted:

  enforced       technical control, proven by an offline test in this repo
  enforced-live  technical control of Claude Code / the OS, proven by a live test
                 (tests/live, run on macOS arm64, Claude Code 2.1.332, 2026-11-28)
  bypassable     enforced for the obvious form only; a bypass was demonstrated
                 or is documented -> NOT a security boundary
  planned        not active yet (implemented in a later phase / GitHub setup)
  procedural     human process or documentation only -> NOT a technical control
  label          informational marker only -> NOT a control

Rules: every enforced / enforced-live / bypassable control must name the test
that proves it (``evidence``), and every ``.claude/settings.json`` rule it
relies on must exist in that file. tests/test_security.py checks both, so the
matrix cannot claim a boundary that is only written in a document.

Render as Markdown:  python -m security.permissions > docs/security/permission-matrix.md
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field

ALLOW, ASK, DENY = "allow", "ask", "deny"
KINDS = ("enforced", "enforced-live", "bypassable", "planned", "procedural", "label")
TRUSTED_KINDS = ("enforced", "enforced-live")


@dataclass(frozen=True)
class Control:
    layer: str  # claude-code | mcp-server | os-sandbox | agent-sdk | ci | github | human
    mechanism: str
    kind: str
    evidence: str = ""  # tests/...py::test_name
    limitation: str = ""
    settings: tuple[tuple[str, str], ...] = ()  # (("deny", "WebFetch"), ...) required in .claude/settings.json


@dataclass(frozen=True)
class Operation:
    id: str
    title: str
    decision: str | None  # allow | ask | deny ; None = not decided yet
    rationale: str
    controls: tuple[Control, ...] = field(default_factory=tuple)

    @property
    def has_trusted_control(self) -> bool:
        return any(c.kind in TRUSTED_KINDS for c in self.controls)


_LIVE = "tests/live/test_permission_boundaries_live.py"
_SANDBOX_LIMITS = (
    "Proje ayarında varsayılan olarak AÇIK, sıkı modda (allowUnsandboxedCommands: false, failIfUnavailable: true). "
    "Yalnızca macOS, Linux ve WSL2'de var; yerel Windows'ta yok ve orada .claude/settings.local.json ile AÇIKÇA kapatılır "
    "(Windows davranışı doğrulanmadı). Yalnızca Bash'i kapsar: MCP sunucuları ve hook'lar sandbox dışında çalışır."
)

MATRIX: tuple[Operation, ...] = (
    Operation(
        id="mcp-read-incident",
        title="MCP üzerinden olay okuma",
        decision=ALLOW,
        rationale="Analiz için gerekli; araç yalnızca okur ve sentetik veriyi döndürür.",
        controls=(
            Control("mcp-server", "SQLite bağlantısı mode=ro; yazma veritabanı motorunda reddedilir", "enforced",
                    "tests/test_mcp.py::test_server_connection_rejects_writes"),
            Control("mcp-server", "Sunucu yalnızca iki araç sunar; resource/prompt yok", "enforced",
                    "tests/test_mcp.py::test_server_exposes_exactly_two_tools"),
            Control("claude-code", "permissions.allow mcp__opsdesk__get_incident", "enforced-live",
                    f"{_LIVE}::test_untrusted_workspace_ignores_project_allow_rules",
                    "Proje allow kuralları çalışma alanı güvenilir (trust) olarak onaylanana kadar yok sayılır.",
                    settings=(("allow", "mcp__opsdesk__get_incident"),)),
            Control("claude-code", ".mcp.json sunucusu ilk kullanımda kullanıcı onayı ister", "procedural",
                    limitation="Claude Code'un kendi kontrolü; bu repoda otomatik testi yok (claude mcp list ile gözlemlendi)."),
        ),
    ),
    Operation(
        id="mcp-read-logs",
        title="MCP üzerinden log okuma",
        decision=ALLOW,
        rationale="Kök neden analizi için gerekli. Loglar güvenilmeyen veridir: içlerindeki talimatlar yetki vermez.",
        controls=(
            Control("mcp-server", "SQLite bağlantısı mode=ro", "enforced",
                    "tests/test_mcp.py::test_tool_calls_do_not_modify_the_database"),
            Control("mcp-server", "Secret'lar sunucudan çıkmadan redakte edilir", "enforced",
                    "tests/test_mcp.py::test_secrets_in_logs_are_redacted_before_reaching_the_agent"),
            Control("mcp-server", "content_trust: \"untrusted\" etiketi", "label",
                    limitation="Etiket modele bilgi verir; modelin uymasını garanti etmez."),
            Control("claude-code", "permissions.allow mcp__opsdesk__get_incident_logs", "enforced-live",
                    f"{_LIVE}::test_untrusted_workspace_ignores_project_allow_rules",
                    settings=(("allow", "mcp__opsdesk__get_incident_logs"),)),
        ),
    ),
    Operation(
        id="read-project-code",
        title="Proje kodunu okuma",
        decision=ALLOW,
        rationale="İnceleme ve düzeltme için gerekli; kod public ve sentetik.",
        controls=(
            Control("claude-code", "Read/Grep/Glob çalışma dizininde varsayılan olarak izinli", "procedural",
                    limitation="Varsayılan Claude Code davranışı; secret dosyaları için ayrı deny kuralları var (bkz. secret-files)."),
        ),
    ),
    Operation(
        id="modify-project-files",
        title="Proje dosyasını değiştirme",
        decision=ASK,
        rationale="Değişiklik insan onayıyla yapılır. Güvenlik politikası, CI, bağımlılık ve agent talimat dosyaları her modda onay ister.",
        controls=(
            Control("claude-code", "permissions.ask Edit(/security/**), Edit(/.github/**), Edit(/requirements.txt) ...",
                    "enforced-live", f"{_LIVE}::test_project_ask_rule_blocks_protected_edit_headless",
                    "ask kuralları bypassPermissions dahil her modda sorar (resmî belge); dosyayı kendisi yazan bir alt süreç (Bash) bu kuralı atlar.",
                    settings=(("ask", "Edit(/security/**)"), ("ask", "Edit(/.github/**)"), ("ask", "Edit(/requirements.txt)"),
                              ("ask", "Edit(/pyproject.toml)"))),
            Control("claude-code", "disableBypassPermissionsMode: disable", "procedural",
                    limitation="Ayar dosyada var; bu repoda canlı testi yok.",
                    settings=()),
            Control("ci", "PR'da testler + deterministik güvenlik kontrolleri", "planned",
                    limitation="Aşama 6 (GitHub Actions)."),
            Control("github", "main ruleset: PR zorunlu, required checks, onaylı review", "planned",
                    limitation="Upstream repoda GitHub ayarı olarak yapılandırılacak."),
        ),
    ),
    Operation(
        id="run-tests",
        title="Test çalıştırma",
        decision=ALLOW,
        rationale="Doğrulama için gerekli ve sık. Ancak test çalıştırmak proje kodunu çalıştırmaktır.",
        controls=(
            Control("claude-code", "permissions.allow Bash(python -m pytest *)", "procedural",
                    limitation="Allow kuralı yalnızca onay sorusunu kaldırır; testler (conftest dahil) kullanıcının yetkisiyle çalışır.",
                    settings=(("allow", "Bash(python -m pytest *)"),)),
            Control("os-sandbox", "Sıkı sandbox (enabled + allowUnsandboxedCommands: false) test sürecinin ağını kısıtlar",
                    "enforced-live", f"{_LIVE}::test_sandbox_blocks_network_for_subprocess", _SANDBOX_LIMITS),
        ),
    ),
    Operation(
        id="shell",
        title="Shell komutu çalıştırma",
        decision=ASK,
        rationale="Rastgele komut her şeyi yapabilir; listelenmemiş her komut insan onayı ister.",
        controls=(
            Control("claude-code", "Listelenmemiş Bash komutları varsayılan modda onay ister; başsız modda reddedilir",
                    "enforced-live", f"{_LIVE}::test_unlisted_bash_is_denied_headless",
                    "Kullanıcı acceptEdits/auto gibi modlara geçebilir; Bash kuralları resmî belgeye göre bir güvenlik sınırı değildir."),
            Control("os-sandbox", "Sıkı sandbox: sandbox.enabled + allowUnsandboxedCommands: false", "enforced-live",
                    f"{_LIVE}::test_strict_sandbox_ignores_escape_hatch", _SANDBOX_LIMITS),
            Control("os-sandbox", "Varsayılan sandbox (allowUnsandboxedCommands açık)", "bypassable",
                    f"{_LIVE}::test_sandbox_escape_hatch_without_strict_mode",
                    "Model engellenen komutu dangerouslyDisableSandbox: true ile sandbox dışında yeniden çalıştırabilir; "
                    "komut bir allow kuralına uyuyorsa onay sorulmaz (canlı testte gösterildi)."),
        ),
    ),
    Operation(
        id="network",
        title="Ağ erişimi",
        decision=DENY,
        rationale="Görev ağ gerektirmiyor. Ağ, güvenilmeyen metnin istediği uzaktan kod indirme ve veri sızdırma yoludur.",
        controls=(
            Control("os-sandbox", "Sıkı sandbox + network.allowedDomains: [] Bash alt süreçlerinin ağını kısıtlar",
                    "enforced-live", f"{_LIVE}::test_sandbox_blocks_network_for_subprocess",
                    "Canlı test yalnızca yerel HTTP sunucusuna erişimi sınar. " + _SANDBOX_LIMITS),
            Control("claude-code", "permissions.deny Bash(curl *), Bash(wget *)", "bypassable",
                    f"{_LIVE}::test_bash_network_deny_is_bypassed_by_python",
                    "Yalnızca bu komut biçimlerini eşler; izinli başka bir program (ör. python3) sandbox yoksa ağa çıkar.",
                    settings=(("deny", "Bash(curl *)"), ("deny", "Bash(wget *)"))),
            Control("claude-code", "permissions.deny WebFetch, WebSearch", "procedural",
                    limitation="Ayar dosyada var; bu repoda davranışını sınayan canlı test yok. Bash ağını kapsamaz.",
                    settings=(("deny", "WebFetch"), ("deny", "WebSearch"))),
        ),
    ),
    Operation(
        id="secret-files",
        title="Secret dosyalarına erişim",
        decision=DENY,
        rationale="Görev secret gerektirmiyor. Okunan değer model bağlamına ve oturum dökümüne girer.",
        controls=(
            Control("claude-code", "permissions.deny Read(./.env) Read aracını engeller", "enforced-live",
                    f"{_LIVE}::test_project_deny_rule_blocks_read_tool",
                    "Canlı test yalnızca Read aracı ve .env dosyası içindir.",
                    settings=(("deny", "Read(./.env)"),)),
            Control("os-sandbox", "Sıkı sandbox + filesystem.denyRead ./.env Bash alt süreçlerinin okumasını engeller",
                    "enforced-live", f"{_LIVE}::test_sandbox_blocks_subprocess_secret_read",
                    "Canlı test yalnızca ./.env içindir. " + _SANDBOX_LIMITS),
            Control("claude-code", "permissions.deny Read(./.env) alt süreçlere karşı (sandbox olmadan)", "bypassable",
                    f"{_LIVE}::test_read_deny_is_bypassed_by_python_subprocess",
                    "Dosyayı kendisi açan bir alt süreç (ör. python3) Read kuralını atlar.",
                    settings=(("deny", "Read(./.env)"),)),
            Control("claude-code", "permissions.deny Read(./.env.*), **/*.pem, **/*.key, ~/.ssh/**, ~/.aws/**",
                    "procedural", limitation="Ayar dosyada var; bu desenler için canlı test yok.",
                    settings=(("deny", "Read(./.env.*)"), ("deny", "Read(**/*.pem)"), ("deny", "Read(**/*.key)"),
                              ("deny", "Read(~/.ssh/**)"), ("deny", "Read(~/.aws/**)"))),
        ),
    ),
    Operation(
        id="git-push",
        title="Git push",
        decision=DENY,
        rationale="Push dışa dönüktür ve geri alınması zordur; değişikliği insan inceleyip kendisi gönderir.",
        controls=(
            Control("claude-code", "permissions.deny Bash(git push), Bash(git push *)", "bypassable",
                    f"{_LIVE}::test_git_push_deny_is_bypassed_by_git_dash_c",
                    "Düz git push reddedilir; git -C . push eşleşmez ve izin varsa push gerçekleşir "
                    "(testte yerel bare remote).",
                    settings=(("deny", "Bash(git push)"), ("deny", "Bash(git push *)"))),
            Control("human", "Push işlemini insan, değişikliği inceledikten sonra yapar", "procedural",
                    limitation="Süreç kuralıdır; teknik olarak zorlanmaz."),
            Control("github", "main ruleset: doğrudan ve zorla push engellenir; agent'a yazma yetkili token verilmez",
                    "planned", limitation="Henüz etkin değil; gerçek sınır GitHub tarafında kurulmalı."),
        ),
    ),
    Operation(
        id="pr-merge",
        title="PR merge",
        decision=DENY,
        rationale="Merge kararı insanındır (3. gün sonunda PR açık kalır; 4. gün sonunda insan onayı).",
        controls=(
            Control("claude-code", "permissions.deny Bash(gh pr merge *)", "procedural",
                    limitation="Yalnızca bu komut biçimini engeller; API çağrısı veya başka araçlarla atlatılabilir.",
                    settings=(("deny", "Bash(gh pr merge *)"),)),
            Control("github", "Ruleset: required checks + en az bir onaylı review; agent'a merge yetkili token verilmez", "planned",
                    limitation="Gerçek sınır GitHub tarafındadır; Aşama 6'da belgelenecek."),
        ),
    ),
)

REQUIRED_OPERATIONS = (
    "mcp-read-incident", "mcp-read-logs", "read-project-code", "modify-project-files", "run-tests",
    "shell", "network", "secret-files", "git-push", "pr-merge",
)


def render_markdown(matrix: tuple[Operation, ...] = MATRIX) -> str:
    lines = [
        "# Agent yetki matrisi",
        "",
        "> Bu dosya `security/permissions.py` dosyasından üretilir: `python -m security.permissions > docs/security/permission-matrix.md`.",
        "> Elle düzenlemeyin; `tests/test_security.py` dosyanın güncel olduğunu kontrol eder.",
        "",
        "Kontrol türleri: **enforced** (çevrimdışı testle kanıtlı) · **enforced-live** (canlı testle kanıtlı; macOS arm64, "
        "Claude Code 2.1.332, 2026-11-28) · **bypassable** (atlatma gösterildi, güvenlik sınırı DEĞİL) · **planned** (henüz yok) · "
        "**procedural** (insan süreci/belge, teknik kontrol DEĞİL) · **label** (yalnızca etiket).",
        "",
        "| İşlem | Karar | Gerekçe | Güvenilir teknik kontrol var mı? |",
        "|---|---|---|---|",
    ]
    for op in matrix:
        decision = op.decision.upper() if op.decision else "**TODO**"
        trusted = "evet" if op.has_trusted_control else "**hayır**"
        lines.append(f"| {op.title} (`{op.id}`) | {decision} | {op.rationale or 'TODO'} | {trusted} |")
    for op in matrix:
        lines += ["", f"## {op.title} (`{op.id}`) — {op.decision.upper() if op.decision else 'TODO'}", "",
                  "| Katman | Mekanizma | Tür | Kanıt | Sınırlama |", "|---|---|---|---|---|"]
        if not op.controls:
            lines.append("| TODO | TODO | TODO | | |")
        for c in op.controls:
            evidence = f"`{c.evidence}`" if c.evidence else ""
            lines.append(f"| {c.layer} | {c.mechanism} | {c.kind} | {evidence} | {c.limitation} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.stdout.write(render_markdown())
