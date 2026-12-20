"""XENORA AI: restricted provider client and transactional project editor.

The model can propose file contents only. It cannot invoke shell commands, read secrets,
choose arbitrary paths, or access files outside the selected deployment workspace.
"""
from __future__ import annotations
import ast, asyncio, json, os, re, shutil, time, uuid
from pathlib import Path
import config as xenora_config

TEXT_SUFFIXES={".py",".js",".mjs",".cjs",".ts",".tsx",".jsx",".php",".json",".yml",".yaml",".toml",".ini",".cfg",".conf",".txt",".md",".html",".xml",".sh"}
SKIP={".git","__pycache__",".venv","venv","node_modules","dist","build",".next"}
SECRET_NAME=re.compile(r"(?:^|[._-])(?:\.env|secrets?|credentials?)(?:$|[._-])",re.I)
SECRET_VALUE=re.compile(r"(?i)(?:bot[ _-]?token|api[ _-]?key|password|secret|authorization)\s*[:=]\s*(['\"])[^'\"]{5,}\1")

class AIError(RuntimeError): pass

def _safe_files(root, max_files=400, max_file_bytes=None, max_total=None):
    max_file_bytes=int(max_file_bytes or xenora_config.XENORA_AI_MAX_FILE_BYTES)
    max_total=int(max_total or xenora_config.XENORA_AI_MAX_PROJECT_BYTES)
    root=Path(root).resolve()
    files=[]; total=0
    for p in sorted(root.rglob("*")):
        if any(x in SKIP for x in p.parts) or p.is_symlink() or not p.is_file(): continue
        if p.suffix.lower() not in TEXT_SUFFIXES or SECRET_NAME.search(p.name): continue
        try: size=p.stat().st_size
        except OSError: continue
        if size>max_file_bytes or total+size>max_total: continue
        files.append(p); total+=size
        if len(files)>=max_files: break
    return files

def _redact(text):
    text=SECRET_VALUE.sub(lambda m:m.group(0).split(m.group(1))[0]+m.group(1)+"[REDACTED]"+m.group(1),text)
    return text

async def _provider(messages):
    """Call the source-configured provider chain; no AI-specific Railway vars."""
    import aiohttp

    providers = tuple(getattr(xenora_config, "XENORA_AI_PROVIDERS", ()))
    if not providers:
        raise AIError("No XENORA AI providers are configured in config.py.")

    errors = []
    timeout_default = int(xenora_config.XENORA_AI_TIMEOUT)
    for provider in providers:
        name = str(provider.get("name") or "configured-provider")
        model = str(provider.get("model") or "").strip()
        base = str(provider.get("base_url") or "").strip().rstrip("/")
        key = str(provider.get("api_key") or "").strip()
        timeout = int(provider.get("timeout") or timeout_default)
        if not model or not base.startswith("https://"):
            errors.append(f"{name}: invalid source configuration")
            continue

        payload = {
            "model": model,
            "messages": messages,
            "temperature": 0.1,
            "max_tokens": 12000,
            "response_format": {"type": "json_object"},
        }
        headers = {"Content-Type": "application/json", "User-Agent": "XENORA-Hosting/AI"}
        if key:
            headers["Authorization"] = "Bearer " + key

        try:
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=timeout)
            ) as session:
                async with session.post(
                    base + "/chat/completions", json=payload, headers=headers
                ) as response:
                    raw = await response.text()
                    if response.status != 200:
                        # Do not include response bodies: upstream errors can echo secrets.
                        raise AIError(f"HTTP {response.status}")
            data = json.loads(raw)
            content = data["choices"][0]["message"].get("content") or ""
            if isinstance(content, list):
                content = "".join(
                    str(part.get("text") or part.get("content") or "")
                    for part in content if isinstance(part, dict)
                )
            content = str(content).strip()
            if not content:
                raise AIError("provider returned an empty response")
            try:
                return json.loads(content)
            except json.JSONDecodeError:
                match = re.search(r"\{.*\}", content, flags=re.S)
                if not match:
                    raise AIError("provider response was not valid JSON")
                return json.loads(match.group(0))
        except Exception as exc:
            errors.append(f"{name}: {type(exc).__name__}: {str(exc)[:120]}")
            continue

    raise AIError("All source-configured XENORA AI providers failed: " + " | ".join(errors[:4]))

def _project_context(root):
    root=Path(root).resolve()
    files=_safe_files(root)
    out=[]
    for p in files:
        rel=p.relative_to(root).as_posix()
        try: body=p.read_text(encoding="utf-8")
        except (UnicodeError,OSError): continue
        out.append({"path":rel,"content":_redact(body)})
    return out

async def propose_edit(root, request, history=None):
    files=await asyncio.to_thread(_project_context,root)
    if not files: raise AIError("No supported text source files were found in this deployment.")
    system=("You are XENORA AI, a source-code editor for one authorized hosted project. "
      "Return ONLY a JSON object: {\"summary\": string, \"changes\": [{\"path\": relative_path, "
      "\"content\": complete_new_file_content}], \"notes\": [string]}. "
      "Only edit/create relative paths inside the project. Never request secrets or reveal values. "
      "Do not edit .env, secret files, deployment metadata, or binary files. "
      "Do not invent existing credentials. Use environment variable names in source. "
      "Preserve unrelated behavior. Keep changes minimal. If request is unsafe or unclear, return "
      "{\"summary\":\"Cannot safely apply this request\",\"changes\":[],\"notes\":[reason]}.")
    user={"request":request,"project_files":files,"conversation":(history or [])[-8:]}
    result=await _provider([{"role":"system","content":system},{"role":"user","content":json.dumps(user,ensure_ascii=False)}])
    changes=result.get("changes")
    if not isinstance(changes,list) or len(changes)>30: raise AIError("AI returned an invalid or oversized edit set.")
    clean=[]
    for item in changes:
        if not isinstance(item,dict): raise AIError("AI returned malformed file changes.")
        rel=str(item.get("path","")).replace("\\","/")
        if not rel or rel.startswith("/") or re.match(r"^[A-Za-z]:",rel) or ".." in Path(rel).parts: raise AIError("AI proposed an unsafe project path.")
        p=Path(rel)
        if p.suffix.lower() not in TEXT_SUFFIXES or SECRET_NAME.search(p.name): raise AIError(f"AI proposed a protected or unsupported file: {rel}")
        content=item.get("content")
        if not isinstance(content,str) or len(content.encode("utf-8"))>256*1024: raise AIError(f"AI file content invalid or too large: {rel}")
        clean.append((rel,content))
    return {"summary":str(result.get("summary","Changes prepared"))[:500],"notes":[str(x)[:300] for x in result.get("notes",[])[:10]],"changes":clean}

def validate_project(root, runtime):
    root=Path(root)
    errors=[]
    if runtime=="python":
        for p in root.rglob("*.py"):
            if any(x in SKIP for x in p.parts): continue
            try: ast.parse(p.read_text(encoding="utf-8"),filename=str(p))
            except (SyntaxError,UnicodeError) as e: errors.append(f"{p.relative_to(root)}: {getattr(e,'lineno','?')}: {getattr(e,'msg',str(e))}")
    elif runtime=="node":
        import subprocess
        node=shutil.which("node")
        if node:
            for p in root.rglob("*"):
                if p.is_file() and p.suffix in {".js",".mjs",".cjs"} and not any(x in SKIP for x in p.parts):
                    r=subprocess.run([node,"--check",str(p)],capture_output=True,text=True,timeout=20)
                    if r.returncode: errors.append((r.stderr or r.stdout)[-500:])
    elif runtime=="php" and shutil.which("php"):
        import subprocess
        for p in root.rglob("*.php"):
            if not any(x in SKIP for x in p.parts):
                r=subprocess.run(["php","-l",str(p)],capture_output=True,text=True,timeout=20)
                if r.returncode: errors.append((r.stderr or r.stdout)[-500:])
    return errors

def apply_changes(root, changes):
    root=Path(root).resolve()
    for rel,content in changes:
        dest=(root/rel).resolve()
        if root not in dest.parents: raise AIError("Proposed path escaped the deployment root.")
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_text(content,encoding="utf-8")

def transactional_stage(root, runtime, changes, backup_root):
    root=Path(root).resolve()
    stage=root.parent/(root.name+".xenora-stage-"+uuid.uuid4().hex[:8])
    backup=Path(backup_root).resolve()/(root.name+"-"+time.strftime("%Y%m%d-%H%M%S")+"-"+uuid.uuid4().hex[:6])
    backup.parent.mkdir(parents=True,exist_ok=True)
    shutil.copytree(root,stage,symlinks=False)
    try:
        apply_changes(stage,changes)
        errors=validate_project(stage,runtime)
        if errors: raise AIError("Validation failed: "+"; ".join(errors[:8]))
        shutil.copytree(root,backup,symlinks=False)
        return stage,backup
    except Exception:
        shutil.rmtree(stage,ignore_errors=True)
        raise

def replace_project(root, stage):
    root=Path(root).resolve(); stage=Path(stage).resolve()
    old=root.parent/(root.name+".xenora-old-"+uuid.uuid4().hex[:8])
    os.replace(root,old)
    try: os.replace(stage,root)
    except Exception:
        os.replace(old,root); raise
    shutil.rmtree(old,ignore_errors=True)
