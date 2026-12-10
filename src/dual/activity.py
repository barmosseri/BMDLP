"""User activity classification and GenAI prompt extraction.

`classify(...)` turns one HTTP request (or its response) into one of
ACTIVITIES, so policy can, for example, allow viewing a cloud drive but
block uploading to it. App-specific rules come first, then generic ones.

`extract_prompt(...)` pulls the user's prompt text out of the request
shapes GenAI services use; when it finds one the activity is "prompt".

`upload_files(...)` lists the files a request uploads (name, declared
type, size). File contents are inspected by the normal pipeline.
"""

from __future__ import annotations

import json
import re
import urllib.parse

ACTIVITIES = ("view", "download", "upload", "edit", "share", "send_message", "prompt", "login", "other")

_FILE_EXT = re.compile(
    r"\.(?:pdf|docx?|xlsx?|xlsm|pptx?|csv|txt|rtf|odt|ods|odp|zip|7z|rar|tar|gz|tgz|bz2|xz|iso|dmg|exe|msi|"
    r"apk|jar|bin|img|pst|ost|eml|msg|bak|sql|db|sqlite|json|xml|key|pem|pfx|p12)$", re.I)
_BINARY_UPLOAD_TYPES = ("application/octet-stream", "application/x-binary", "application/zip", "application/pdf")

# (apps, methods or None for any, regex on "path?query", activity). First match wins.
_APP_RULES: list[tuple[frozenset, frozenset | None, re.Pattern, str]] = []


def _rule(apps, methods, pattern, activity):
    _APP_RULES.append((frozenset(apps), frozenset(methods) if methods else None, re.compile(pattern, re.I), activity))


_GOOGLE = ("Google Drive", "Google Docs")
_rule(_GOOGLE, None, r"/upload/|uploadType=|/upload\?", "upload")
_rule(_GOOGLE, None, r"/permissions|/sharing|/share\b|/invite|addPermission", "share")
_rule(_GOOGLE, ("GET",), r"/export|export=download|alt=media|/download|/uc\?", "download")
_rule(_GOOGLE, ("POST", "PUT", "PATCH"), r"/save|/bind|/edit|/mutate|/batchUpdate|/files/", "edit")
_MS = ("OneDrive", "SharePoint", "Microsoft Graph")
_rule(_MS, None, r"createUploadSession|/Files/add|/upload|uploadSession|/StartUpload|/ContinueUpload", "upload")
_rule(_MS, ("PUT",), r"/content\b", "upload")
_rule(_MS, None, r"/invite\b|/createLink|/permissions|/sharing|ShareObject|UpdateDocumentSharingInfo|"
                 r"/addPermission|SP\.Web\.ShareObject", "share")
_rule(_MS, ("POST",), r"/sendMail|SendEmail|/chats/[^/]+/messages|/channels/[^/]+/messages|/messages/[^/]+/send",
      "send_message")
_rule(_MS, ("GET",), r"/content\b|download\.aspx|/download|\$value", "download")
_rule(_MS, ("POST", "PUT", "PATCH", "MERGE"), r"/_api/|/items/|/drive/|/workbook/", "edit")
_rule(("Dropbox",), None, r"/files/upload|/upload_session|/files/save_url|/file_requests", "upload")
_rule(("Dropbox",), None, r"/sharing/|/share_folder|/add_file_member|/add_folder_member|/create_shared_link", "share")
_rule(("Dropbox",), None, r"/files/download|/files/export|/get_temporary_link|/get_thumbnail|dl=1", "download")
_rule(("Dropbox",), ("POST",), r"/files/(?:move|copy|delete|create_folder)|/paper/", "edit")
_rule(("Box",), None, r"/files/content|/upload|upload\.box\.com|/upload_sessions", "upload")
_rule(("Box",), None, r"/collaborations|shared_link|/invites", "share")
_rule(("Box",), ("GET",), r"/content\b|/download", "download")
_rule(("GitHub",), None, r"git-receive-pack|/releases/[^/]+/assets|/upload\b|uploads\.github\.com", "upload")
_rule(("GitHub",), None, r"git-upload-pack|/zipball|/tarball|/archive/|/releases/download/|/raw/", "download")
_rule(("GitHub",), None, r"/collaborators|/invitations|/visibility|/teams/[^/]+/repos", "share")
_rule(("GitHub",), ("POST",), r"^/gists?\b|/gists$", "upload")
_rule(("GitHub",), ("POST",), r"/comments\b|/issues$|/pulls$|/reviews\b", "send_message")
_rule(("GitHub",), ("PUT", "PATCH", "DELETE"), r"/contents/|/git/", "edit")
_rule(("Gmail",), None, r"act=sm\b|/messages/send|/drafts/send|/sync/u/\d+/i/s\b", "send_message")
_rule(("Gmail",), None, r"/upload/|attachment.*upload|act=uploadattachment|uploadType=", "upload")
_rule(("Gmail",), ("GET",), r"view=att|disp=(?:safe|attd|inline)|/attachments/", "download")
_rule(("Outlook Web",), None, r"action=(?:CreateAttachment|CreateAttachmentFromLocalFile|UploadFile)", "upload")
_rule(("Outlook Web",), None, r"action=(?:SendItem|CreateItem)|/sendMail|/send\b", "send_message")
_rule(("Outlook Web",), None, r"action=GetAttachment|/attachment|/download", "download")
_rule(("Outlook Web",), None, r"action=(?:AddSharedFolder|UpdateFolderPermissions)", "share")
_rule(("Slack",), None, r"files\.upload|files\.getUploadURLExternal|files\.completeUploadExternal|/upload/", "upload")
_rule(("Slack",), None, r"chat\.(?:postMessage|meMessage|scheduleMessage)|chat\.update", "send_message")
_rule(("Slack",), None, r"conversations\.invite|files\.sharedPublicURL|shareFile|conversations\.share", "share")
_rule(("Slack",), ("GET",), r"files\.slack\.com|/files-pri/|/download/", "download")
_rule(("Teams",), None, r"/v1/objects|/upload|/files/", "upload")
_rule(("Teams",), ("POST",), r"/messages\b|/conversations/[^/]+/messages", "send_message")
_rule(("WhatsApp",), ("POST",), r"/mms/|/upload", "upload")
_rule(("WhatsApp",), ("GET",), r"/mms/|/d/f/", "download")
_rule(("WeTransfer",), None, r"/transfers|/upload|/files", "upload")

_LOGIN = re.compile(r"/(?:login|logon|signin|sign-in|sign_in|oauth2?|authorize|saml|sso|session|auth)\b"
                    r"|/token\b|/v\d+/auth|/accounts/", re.I)
_SHARE = re.compile(r"/(?:share|shares|sharing|permissions?|invite|invites|invitations|collaborators?|acl)\b"
                    r"|shareLink|createLink|ShareObject", re.I)
_SEND = re.compile(r"/(?:send|messages?|chat|chats|mail|sendmail|post|comments?|reply|conversation|replies)\b"
                   r"|postMessage|sendMessage", re.I)
_UPLOAD = re.compile(r"/(?:upload|uploads|import|attach|attachments?|media)\b|uploadType=|upload_session", re.I)
_DOWNLOAD = re.compile(r"/(?:download|downloads|export|raw|attachment)\b|[?&](?:dl|download|export)=|alt=media", re.I)
_EDIT = re.compile(r"/(?:edit|save|update|documents?|docs?|files?|items?|pages?|sheets?|contents?|drive|wiki)\b"
                   r"|batchUpdate|mutate", re.I)


def _header(headers, name: str) -> str:
    if headers is None:
        return ""
    if hasattr(headers, "get"):
        return str(headers.get(name, "") or "")
    for key, value in headers:
        if str(key).lower() == name.lower():
            return str(value)
    return ""


def _mime(content_type: str) -> str:
    return (content_type or "").split(";")[0].strip().lower()


def _is_file_upload(method: str, content_type: str, body_kind: str, headers, files) -> bool:
    mime = _mime(content_type)
    if method not in ("POST", "PUT", "PATCH"):
        return False
    if files:
        return True
    if body_kind in ("document", "binary"):
        return True
    if mime in _BINARY_UPLOAD_TYPES or mime.startswith(("image/", "video/", "audio/")):
        return True
    return bool(_header(headers, "X-File-Name") or _header(headers, "X-Goog-Upload-File-Name")
                or "filename" in _header(headers, "Content-Disposition").lower())


def _response_activity(method: str, target: str, response_headers) -> str | None:
    disposition = _header(response_headers, "Content-Disposition").lower()
    if disposition.startswith("attachment") or ("filename" in disposition and "inline" not in disposition):
        return "download"
    mime = _mime(_header(response_headers, "Content-Type"))
    if method == "GET" and (mime in _BINARY_UPLOAD_TYPES or _FILE_EXT.search(target.split("?")[0])):
        return "download"
    return None


def _app_rule(app: str, method: str, host: str, target: str) -> str | None:
    for apps, methods, pattern, activity in _APP_RULES:
        if app in apps and (methods is None or method in methods) and (
                pattern.search(target) or pattern.search(host)):
            return activity
    return None


def _generic(method: str, target: str, content_type: str, body_kind: str, headers, files) -> str:
    path = target.split("?")[0]
    if method in ("GET", "HEAD"):
        if _DOWNLOAD.search(target) or _FILE_EXT.search(path):
            return "download"
        return "view"
    if method in ("OPTIONS", "CONNECT", "TRACE"):
        return "other"
    if method == "POST" and _LOGIN.search(path):
        return "login"
    if _SHARE.search(target):
        return "share"
    if _is_file_upload(method, content_type, body_kind, headers, files) or (
            method in ("POST", "PUT") and _UPLOAD.search(target)):
        return "upload"
    if method == "POST" and _SEND.search(path):
        return "send_message"
    if method in ("PATCH", "PUT", "DELETE") or _EDIT.search(path):
        return "edit"
    return "other"


def classify(method: str, host: str, path: str, query: str = "", headers=None, content_type: str = "",
             body_kind: str = "", app: str = "", response_headers=None, files=None) -> str:
    """One of ACTIVITIES for this request (or, with `response_headers`, for
    the request/response pair: an attachment response is a download)."""
    method = (method or "GET").upper()
    path = path or "/"
    target = f"{path}?{query}" if query else path
    if response_headers is not None:
        hit = _response_activity(method, target, response_headers)
        if hit:
            return hit
    hit = _app_rule(app, method, (host or "").lower(), target)
    if hit:
        return hit
    return _generic(method, target, content_type, body_kind, headers, files)


# ------------------------------------------------------------------ prompts

_MAX_PROMPT = 200_000
_PROMPT_KEYS = ("prompt", "input", "query", "q", "question", "message", "text", "content", "inputs", "instruction")


def _texts(node, depth: int = 0) -> list[str]:
    """Text in one message's content: a string, a list of parts, or a
    ChatGPT-style {"parts": [...]} / {"text": ...} object."""
    if depth > 6 or node is None:
        return []
    if isinstance(node, str):
        return [node] if node.strip() else []
    if isinstance(node, list):
        return [t for item in node for t in _texts(item, depth + 1)]
    if isinstance(node, dict):
        if node.get("type") in ("image", "image_url", "input_image", "file", "input_file", "document"):
            return []
        for key in ("text", "parts", "content", "value", "input_text"):
            if key in node:
                return _texts(node[key], depth + 1)
    return []


def _user_messages(messages) -> list[str]:
    if not isinstance(messages, list):
        return []
    out: list[str] = []
    for m in messages:
        if not isinstance(m, dict):
            continue
        role = m.get("role")
        if role is None and isinstance(m.get("author"), dict):
            role = m["author"].get("role")
        if role in (None, "user", "human"):
            out += _texts(m.get("content", m.get("parts", m.get("text"))))
    return out


def _from_json(data) -> list[str]:
    if isinstance(data, list):
        return [t for item in data[:50] for t in _from_json(item)] if data and isinstance(data[0], dict) else []
    if not isinstance(data, dict):
        return []
    if isinstance(data.get("messages"), list):  # OpenAI, Anthropic, ChatGPT web, Mistral, Groq...
        texts = _user_messages(data["messages"])
        if texts:
            return texts
    if isinstance(data.get("contents"), list):  # Gemini API
        texts = _user_messages(data["contents"])
        if texts:
            return texts
    if isinstance(data.get("input"), list):  # OpenAI responses API
        texts = _user_messages(data["input"]) or _texts(data["input"])
        if texts:
            return texts
    for key in _PROMPT_KEYS:
        value = data.get(key)
        if isinstance(value, (str, list, dict)):
            texts = _texts(value)
            if texts:
                return texts
    for key in ("arguments", "params", "data", "payload", "body", "request"):  # wrapped (Copilot, JSON-RPC)
        if isinstance(data.get(key), (dict, list)):
            texts = _from_json(data[key])
            if texts:
                return texts
    return []


def _first_string(node, depth: int = 0) -> str | None:
    if depth > 8:
        return None
    if isinstance(node, str):
        return node if node.strip() else None
    if isinstance(node, list):
        for item in node:
            hit = _first_string(item, depth + 1)
            if hit:
                return hit
    return None


def _gemini_web(form: str) -> list[str]:
    """Gemini web app: f.req=[null,"<json string>"]; the prompt is the first
    string of the inner array. Best effort: the shape is not documented."""
    values = urllib.parse.parse_qs(form, keep_blank_values=False).get("f.req")
    if not values:
        return []
    try:
        outer = json.loads(values[0])
        inner = next((json.loads(x) for x in outer if isinstance(x, str) and x[:1] == "["), None)
    except (ValueError, TypeError):
        return []
    hit = _first_string(inner)
    return [hit] if hit else []


def extract_prompt(content_type: str, body: bytes | str | None) -> str | None:
    """The prompt text of a GenAI request, or None if it does not look like one."""
    if not body:
        return None
    if isinstance(body, bytes):
        if len(body) > 10 * 1024 * 1024:
            return None
        body = body.decode("utf-8", "replace")
    mime = _mime(content_type)
    texts: list[str] = []
    if mime == "application/x-www-form-urlencoded" or (not mime and body.startswith("f.req=")):
        texts = _gemini_web(body)
        if not texts:
            params = urllib.parse.parse_qs(body)
            texts = [v for k in _PROMPT_KEYS for v in params.get(k, [])][:1]
    else:
        stripped = body.lstrip()
        if stripped[:1] in ("{", "["):
            try:
                texts = _from_json(json.loads(stripped))
            except ValueError:
                texts = []
        elif mime.startswith("text/plain") and stripped:
            texts = [stripped]
    joined = "\n".join(t for t in texts if t.strip())
    return joined[:_MAX_PROMPT] if joined.strip() else None


# -------------------------------------------------------------------- files

def _multipart_files(content_type: str, body: bytes) -> list[dict]:
    match = re.search(r'boundary="?([^";]+)"?', content_type or "", re.I)
    if not match or not body:
        return []
    delim = b"--" + match.group(1).encode("latin-1")
    files = []
    for chunk in body.split(delim)[1:]:
        if chunk.startswith(b"--"):
            break
        head, sep, data = chunk.lstrip(b"\r\n").partition(b"\r\n\r\n")
        if not sep:
            continue
        head_text = head.decode("utf-8", "replace")
        name = _disposition_filename(head_text)
        if name is None:
            continue
        ctype = re.search(r"^content-type:\s*([^\r\n;]+)", head_text, re.I | re.M)
        if data.endswith(b"\r\n"):
            data = data[:-2]
        files.append({"name": name, "declared_type": ctype.group(1).strip().lower() if ctype else "",
                      "size": len(data)})
    return files


def _disposition_filename(text: str) -> str | None:
    star = re.search(r"filename\*\s*=\s*([^;\r\n]+)", text, re.I)
    if star:
        value = star.group(1).strip().strip('"')
        return urllib.parse.unquote(value.split("''", 1)[-1])
    plain = re.search(r'filename\s*=\s*("([^"]*)"|[^;\r\n]+)', text, re.I)
    if plain:
        return plain.group(2) if plain.group(2) is not None else plain.group(1).strip()
    return None


def _single_file_name(headers, query: str) -> str | None:
    name = _disposition_filename(_header(headers, "Content-Disposition"))
    if name:
        return name
    for key in ("X-File-Name", "X-Goog-Upload-File-Name", "Slug", "X-Filename"):
        value = _header(headers, key)
        if value:
            return urllib.parse.unquote(value)
    arg = _header(headers, "Dropbox-API-Arg")
    if arg:
        try:
            path = json.loads(arg).get("path") or ""
            return path.rsplit("/", 1)[-1] or None
        except (ValueError, AttributeError):
            return None
    params = urllib.parse.parse_qs(query or "")
    for key in ("filename", "name", "fileName"):
        if params.get(key):
            return params[key][0]
    return None


def upload_files(headers, content_type: str, body: bytes | None, query: str = "", activity: str = "") -> list[dict]:
    """Files uploaded by this request: [{name, declared_type, size}]."""
    body = body or b""
    if _mime(content_type).startswith("multipart/"):
        return _multipart_files(content_type, body)
    if activity != "upload" or not body:
        return []
    name = _single_file_name(headers, query) or ""
    return [{"name": name, "declared_type": _mime(content_type), "size": len(body)}]
