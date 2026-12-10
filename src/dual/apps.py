"""Application catalogue: which cloud application a host belongs to.

`classify(host)` returns `(app, category)`. Categories:
genai, cloud_storage, email, code_hosting, collaboration, file_sharing, other.
Unknown hosts get their registrable domain as the app name and "other".

Patterns are exact host names or `*.domain` (the domain itself and every
subdomain). Administrators add or override entries in config.yaml
(`dual.apps`); their entries are checked before the built-in ones.
"""

from __future__ import annotations

CATEGORIES = ("genai", "cloud_storage", "email", "code_hosting", "collaboration", "file_sharing", "other")

# Order matters only where patterns overlap: more specific ones come first.
BUILTIN_APPS: list[tuple[str, str, str]] = [
    # --- Generative AI
    ("chatgpt.com", "ChatGPT", "genai"),
    ("*.chatgpt.com", "ChatGPT", "genai"),
    ("chat.openai.com", "ChatGPT", "genai"),
    ("*.oaiusercontent.com", "ChatGPT", "genai"),
    ("api.openai.com", "OpenAI API", "genai"),
    ("*.openai.com", "OpenAI", "genai"),
    ("*.openai.azure.com", "Azure OpenAI", "genai"),
    ("gemini.google.com", "Gemini", "genai"),
    ("bard.google.com", "Gemini", "genai"),
    ("generativelanguage.googleapis.com", "Gemini API", "genai"),
    ("aistudio.google.com", "Google AI Studio", "genai"),
    ("notebooklm.google.com", "NotebookLM", "genai"),
    ("*.aiplatform.googleapis.com", "Vertex AI", "genai"),
    ("claude.ai", "Claude", "genai"),
    ("*.claude.ai", "Claude", "genai"),
    ("api.anthropic.com", "Anthropic API", "genai"),
    ("*.anthropic.com", "Claude", "genai"),
    ("copilot.microsoft.com", "Copilot", "genai"),
    ("*.copilot.microsoft.com", "Copilot", "genai"),
    ("sydney.bing.com", "Copilot", "genai"),
    ("copilot.cloud.microsoft", "Copilot", "genai"),
    ("*.githubcopilot.com", "GitHub Copilot", "genai"),
    ("copilot-proxy.githubusercontent.com", "GitHub Copilot", "genai"),
    ("*.perplexity.ai", "Perplexity", "genai"),
    ("*.deepseek.com", "DeepSeek", "genai"),
    ("*.mistral.ai", "Mistral", "genai"),
    ("*.huggingface.co", "Hugging Face", "genai"),
    ("*.hf.space", "Hugging Face", "genai"),
    ("*.poe.com", "Poe", "genai"),
    ("*.character.ai", "Character.AI", "genai"),
    ("*.openrouter.ai", "OpenRouter", "genai"),
    ("*.groq.com", "Groq", "genai"),
    ("grok.com", "Grok", "genai"),
    ("*.grok.com", "Grok", "genai"),
    ("*.x.ai", "Grok", "genai"),
    ("*.cohere.com", "Cohere", "genai"),
    ("*.cohere.ai", "Cohere", "genai"),
    ("*.together.ai", "Together AI", "genai"),
    ("*.together.xyz", "Together AI", "genai"),
    ("*.fireworks.ai", "Fireworks AI", "genai"),
    ("*.replicate.com", "Replicate", "genai"),
    ("*.you.com", "You.com", "genai"),
    ("*.jasper.ai", "Jasper", "genai"),
    ("*.writesonic.com", "Writesonic", "genai"),
    ("*.quillbot.com", "QuillBot", "genai"),
    ("*.meta.ai", "Meta AI", "genai"),
    ("*.qwen.ai", "Qwen", "genai"),
    ("*.kimi.com", "Kimi", "genai"),
    ("*.moonshot.cn", "Kimi", "genai"),
    ("*.manus.im", "Manus", "genai"),
    ("*.cursor.sh", "Cursor", "genai"),
    ("*.cursor.com", "Cursor", "genai"),
    ("*.codeium.com", "Windsurf", "genai"),
    ("*.windsurf.com", "Windsurf", "genai"),
    ("*.tabnine.com", "Tabnine", "genai"),
    # --- Collaboration (before the generic Microsoft / Google entries)
    ("teams.microsoft.com", "Teams", "collaboration"),
    ("teams.live.com", "Teams", "collaboration"),
    ("*.teams.microsoft.com", "Teams", "collaboration"),
    ("teams.cloud.microsoft", "Teams", "collaboration"),
    ("*.slack.com", "Slack", "collaboration"),
    ("*.slack-edge.com", "Slack", "collaboration"),
    ("*.slack-files.com", "Slack", "collaboration"),
    ("web.whatsapp.com", "WhatsApp", "collaboration"),
    ("*.whatsapp.net", "WhatsApp", "collaboration"),
    ("web.telegram.org", "Telegram", "collaboration"),
    ("*.discord.com", "Discord", "collaboration"),
    ("*.zoom.us", "Zoom", "collaboration"),
    ("*.webex.com", "Webex", "collaboration"),
    ("*.atlassian.net", "Atlassian", "collaboration"),
    ("*.notion.so", "Notion", "collaboration"),
    ("*.notion.site", "Notion", "collaboration"),
    ("*.trello.com", "Trello", "collaboration"),
    ("*.asana.com", "Asana", "collaboration"),
    ("*.monday.com", "monday.com", "collaboration"),
    ("*.miro.com", "Miro", "collaboration"),
    ("*.figma.com", "Figma", "collaboration"),
    ("*.canva.com", "Canva", "collaboration"),
    ("docs.google.com", "Google Docs", "collaboration"),
    ("sheets.google.com", "Google Docs", "collaboration"),
    ("slides.google.com", "Google Docs", "collaboration"),
    ("chat.google.com", "Google Chat", "collaboration"),
    ("meet.google.com", "Google Meet", "collaboration"),
    # --- E-mail
    ("mail.google.com", "Gmail", "email"),
    ("inbox.google.com", "Gmail", "email"),
    ("gmail.googleapis.com", "Gmail", "email"),
    ("outlook.office.com", "Outlook Web", "email"),
    ("outlook.office365.com", "Outlook Web", "email"),
    ("outlook.live.com", "Outlook Web", "email"),
    ("outlook.cloud.microsoft", "Outlook Web", "email"),
    ("*.mail.yahoo.com", "Yahoo Mail", "email"),
    ("mail.yahoo.com", "Yahoo Mail", "email"),
    ("*.proton.me", "Proton Mail", "email"),
    ("*.protonmail.com", "Proton Mail", "email"),
    ("*.tutanota.com", "Tuta Mail", "email"),
    ("*.tuta.com", "Tuta Mail", "email"),
    ("*.zoho.com", "Zoho Mail", "email"),
    ("*.gmx.com", "GMX Mail", "email"),
    ("*.mail.com", "Mail.com", "email"),
    ("*.icloud.com", "iCloud", "cloud_storage"),
    # --- Cloud storage
    ("drive.google.com", "Google Drive", "cloud_storage"),
    ("drive.usercontent.google.com", "Google Drive", "cloud_storage"),
    ("*.drive.google.com", "Google Drive", "cloud_storage"),
    ("*.googleusercontent.com", "Google Drive", "cloud_storage"),
    ("www.googleapis.com", "Google Drive", "cloud_storage"),
    ("content.googleapis.com", "Google Drive", "cloud_storage"),
    ("*.sharepoint.com", "SharePoint", "cloud_storage"),
    ("*.sharepoint-df.com", "SharePoint", "cloud_storage"),
    ("onedrive.live.com", "OneDrive", "cloud_storage"),
    ("*.onedrive.live.com", "OneDrive", "cloud_storage"),
    ("*.onedrive.com", "OneDrive", "cloud_storage"),
    ("*.1drv.ms", "OneDrive", "cloud_storage"),
    ("1drv.ms", "OneDrive", "cloud_storage"),
    ("*.files.1drv.com", "OneDrive", "cloud_storage"),
    ("graph.microsoft.com", "Microsoft Graph", "cloud_storage"),
    ("*.dropbox.com", "Dropbox", "cloud_storage"),
    ("*.dropboxapi.com", "Dropbox", "cloud_storage"),
    ("*.dropboxusercontent.com", "Dropbox", "cloud_storage"),
    ("*.box.com", "Box", "cloud_storage"),
    ("*.boxcloud.com", "Box", "cloud_storage"),
    ("*.box.net", "Box", "cloud_storage"),
    ("*.mega.nz", "MEGA", "cloud_storage"),
    ("*.mega.io", "MEGA", "cloud_storage"),
    ("*.pcloud.com", "pCloud", "cloud_storage"),
    ("*.sync.com", "Sync.com", "cloud_storage"),
    ("*.idrive.com", "IDrive", "cloud_storage"),
    ("*.s3.amazonaws.com", "Amazon S3", "cloud_storage"),
    ("s3.amazonaws.com", "Amazon S3", "cloud_storage"),
    ("*.blob.core.windows.net", "Azure Blob Storage", "cloud_storage"),
    ("storage.googleapis.com", "Google Cloud Storage", "cloud_storage"),
    # --- Code hosting
    ("github.com", "GitHub", "code_hosting"),
    ("*.github.com", "GitHub", "code_hosting"),
    ("*.githubusercontent.com", "GitHub", "code_hosting"),
    ("gist.github.com", "GitHub", "code_hosting"),
    ("*.gitlab.com", "GitLab", "code_hosting"),
    ("gitlab.com", "GitLab", "code_hosting"),
    ("*.bitbucket.org", "Bitbucket", "code_hosting"),
    ("bitbucket.org", "Bitbucket", "code_hosting"),
    ("*.dev.azure.com", "Azure DevOps", "code_hosting"),
    ("dev.azure.com", "Azure DevOps", "code_hosting"),
    ("*.visualstudio.com", "Azure DevOps", "code_hosting"),
    ("*.sourceforge.net", "SourceForge", "code_hosting"),
    ("*.codeberg.org", "Codeberg", "code_hosting"),
    ("*.replit.com", "Replit", "code_hosting"),
    ("*.codepen.io", "CodePen", "code_hosting"),
    ("*.jsfiddle.net", "JSFiddle", "code_hosting"),
    ("*.codesandbox.io", "CodeSandbox", "code_hosting"),
    # --- File sharing and paste sites
    ("*.wetransfer.com", "WeTransfer", "file_sharing"),
    ("*.we.tl", "WeTransfer", "file_sharing"),
    ("*.pastebin.com", "Pastebin", "file_sharing"),
    ("*.hastebin.com", "Hastebin", "file_sharing"),
    ("*.paste.ee", "Paste.ee", "file_sharing"),
    ("*.ghostbin.com", "Ghostbin", "file_sharing"),
    ("*.controlc.com", "ControlC", "file_sharing"),
    ("*.privatebin.net", "PrivateBin", "file_sharing"),
    ("*.rentry.co", "Rentry", "file_sharing"),
    ("*.justpaste.it", "JustPaste.it", "file_sharing"),
    ("*.dpaste.org", "dpaste", "file_sharing"),
    ("*.file.io", "file.io", "file_sharing"),
    ("*.transfer.sh", "transfer.sh", "file_sharing"),
    ("*.sendspace.com", "SendSpace", "file_sharing"),
    ("*.mediafire.com", "MediaFire", "file_sharing"),
    ("*.4shared.com", "4shared", "file_sharing"),
    ("*.zippyshare.com", "Zippyshare", "file_sharing"),
    ("*.gofile.io", "Gofile", "file_sharing"),
    ("*.anonfiles.com", "AnonFiles", "file_sharing"),
    ("*.filebin.net", "Filebin", "file_sharing"),
    ("*.smash.gg", "Smash", "file_sharing"),
    ("*.fromsmash.com", "Smash", "file_sharing"),
    ("*.swisstransfer.com", "SwissTransfer", "file_sharing"),
    ("*.tempsend.com", "TempSend", "file_sharing"),
    ("*.uploadfiles.io", "UploadFiles", "file_sharing"),
    ("*.catbox.moe", "Catbox", "file_sharing"),
    ("*.imgur.com", "Imgur", "file_sharing"),
]

# Second-level labels under which registrations happen one level deeper
# (company.co.uk, company.co.il). Not the full public suffix list, just the
# common ones, so unknown hosts get a sensible app name.
_SECOND_LEVEL = {
    "co", "com", "net", "org", "gov", "ac", "edu", "mil", "ltd", "plc", "nic", "or", "ne", "go", "muni", "idf",
}


def _matches(host: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith("." + base)
    return host == pattern


def registrable_domain(host: str) -> str:
    host = (host or "").strip().lower().rstrip(".")
    if not host or host.replace(".", "").isdigit() or ":" in host:
        return host
    labels = host.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


class AppCatalogue:
    def __init__(self, extra: list | None = None):
        rules: list[tuple[str, str, str]] = []
        for item in extra or []:
            data = item if isinstance(item, dict) else item.model_dump()
            category = str(data.get("category") or "other").lower()
            if category not in CATEGORIES:
                category = "other"
            pattern = str(data["pattern"]).strip().lower().rstrip(".")
            rules.append((pattern, str(data["app"]), category))
        self.rules = rules + [(p.lower(), a, c) for p, a, c in BUILTIN_APPS]
        self._cache: dict[str, tuple[str, str]] = {}

    def classify(self, host: str) -> tuple[str, str]:
        host = (host or "").strip().lower().rstrip(".")
        hit = self._cache.get(host)
        if hit is not None:
            return hit
        result = next(((app, cat) for pattern, app, cat in self.rules if _matches(host, pattern)), None)
        if result is None:
            result = (registrable_domain(host) or "unknown", "other")
        if len(self._cache) < 10000:
            self._cache[host] = result
        return result


_default = AppCatalogue()


def classify(host: str, catalogue: AppCatalogue | None = None) -> tuple[str, str]:
    """(app name, category) for `host`."""
    return (catalogue or _default).classify(host)
