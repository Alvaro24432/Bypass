
import ipaddress, socket
from urllib.parse import urlparse, urljoin
import requests
from bs4 import BeautifulSoup
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
UA = "LinkInspector/1.0 (passive metadata inspection)"
MAX_BYTES = 1_500_000
TIMEOUT = 12
MAX_REDIRECTS = 5

PAGE = r"""
<!doctype html><html lang="pt-br"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Analisador de links</title>
<style>
:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;background:#0b1020;color:#e8edf7;font:16px system-ui}
main{max-width:850px;margin:35px auto;padding:20px}.panel{background:#141c30;border:1px solid #293550;border-radius:18px;padding:22px}
h1{margin:0 0 8px;font-size:27px}.muted{color:#aab6cc;line-height:1.5}
input{width:100%;padding:15px;border-radius:10px;border:1px solid #405071;background:#0c1426;color:white;font-size:16px;margin:14px 0}
button{background:#6d8cff;color:#071020;border:0;padding:13px 19px;border-radius:10px;font-weight:700;font-size:15px;cursor:pointer}
button:disabled{opacity:.5}.section{margin-top:18px;padding:16px;background:#0d1528;border-radius:12px;overflow-wrap:anywhere}
.item{padding:10px 0;border-bottom:1px solid #26334b}.item:last-child{border:0}
a{color:#9eb4ff;overflow-wrap:anywhere}.tag{display:inline-block;background:#243451;padding:4px 8px;border-radius:6px;margin:3px;font-size:12px}
#error{color:#ffaaaa}.small{font-size:13px}.hide{display:none}
@media(max-width:600px){main{margin:10px auto;padding:12px}.panel{padding:17px}h1{font-size:23px}}
</style></head><body><main><div class="panel">
<h1>🔎 Analisador de links</h1>
<p class="muted">Cole um link encurtado para examinar redirecionamentos e informações públicas presentes na resposta da página. Não precisa enviar HAR.</p>
<form id="f"><input id="url" type="url" placeholder="https://exemplo.com/abc" required>
<button id="go">Analisar link</button></form><p id="status" class="muted"></p><p id="error"></p>
<div id="results" class="hide">
<div class="section"><b>Endereço final observado</b><div id="final"></div></div>
<div class="section"><b>Redirecionamentos</b><div id="redirects"></div></div>
<div class="section"><b>Título e metadados</b><div id="meta"></div></div>
<div class="section"><b>URLs encontradas</b><div id="urls"></div></div>
<div class="section"><b>Possíveis identificadores</b><div id="ids"></div></div>
</div>
<p class="muted small">A análise é passiva: não resolve CAPTCHA, não envia formulários, não executa JavaScript e não tenta contornar proteções. Páginas dinâmicas ou bloqueadas podem não revelar tudo.</p>
</div></main>
<script>
const $=id=>document.getElementById(id);
$("f").addEventListener("submit",async e=>{
 e.preventDefault(); $("error").textContent=""; $("results").classList.add("hide");
 $("status").textContent="Analisando…"; $("go").disabled=true;
 try{
  const r=await fetch("/analyze",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url:$("url").value})});
  const d=await r.json(); if(!r.ok) throw new Error(d.error||"Falha na análise");
  $("final").textContent=d.final_url||"Não identificado";
  const list=(id,arr)=>{const el=$(id);el.replaceChildren(); if(!arr.length){el.textContent="Nenhum encontrado.";return}
   arr.forEach(v=>{const div=document.createElement("div");div.className="item"; if(id==="urls"){const a=document.createElement("a");a.href=v;a.textContent=v;a.target="_blank";a.rel="noopener noreferrer";div.append(a)}else div.textContent=v;el.append(div)})};
  list("redirects",d.redirects); list("urls",d.urls); list("ids",d.identifiers);
  $("meta").textContent=[d.title,d.description].filter(Boolean).join(" — ")||"Nenhum metadado encontrado.";
  $("results").classList.remove("hide");$("status").textContent="Análise concluída.";
 }catch(err){$("error").textContent=err.message;$("status").textContent=""}
 finally{$("go").disabled=false}
});
</script></body></html>
"""

def public_url(url):
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        raise ValueError("Informe um endereço HTTP ou HTTPS válido.")
    try:
        infos = socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme=="https" else 80))
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if not ip.is_global:
                raise ValueError("Por segurança, endereços locais ou privados não são permitidos.")
    except socket.gaierror:
        raise ValueError("Não foi possível localizar o domínio.")
    return url

def safe_get(url):
    current = public_url(url)
    redirects=[]
    session=requests.Session()
    session.headers.update({"User-Agent":UA,"Accept":"text/html,application/xhtml+xml"})
    for _ in range(MAX_REDIRECTS+1):
        public_url(current)
        resp=session.get(current,allow_redirects=False,timeout=TIMEOUT,stream=True)
        if resp.is_redirect or resp.is_permanent_redirect:
            loc=resp.headers.get("Location")
            resp.close()
            if not loc: break
            nxt=urljoin(current,loc)
            redirects.append(nxt)
            current=nxt
            continue
        content=resp.raw.read(MAX_BYTES+1,decode_content=True)
        ctype=resp.headers.get("Content-Type","")
        final=resp.url
        resp.close()
        if len(content)>MAX_BYTES: content=content[:MAX_BYTES]
        if "html" not in ctype.lower() and not content.lstrip().lower().startswith((b"<!doctype html",b"<html")):
            return final,redirects,"",None
        return final,redirects,content,None
    raise ValueError("Muitos redirecionamentos ou resposta inválida.")

@app.get("/")
def home():
    return render_template_string(PAGE)

@app.post("/analyze")
def analyze():
    data=request.get_json(silent=True) or {}
    url=(data.get("url") or "").strip()
    try:
        final, redirects, body, _ = safe_get(url)
        urls=set([final]+redirects)
        title=description=""
        identifiers=set()
        if body:
            soup=BeautifulSoup(body,"html.parser")
            if soup.title: title=soup.title.get_text(" ",strip=True)[:300]
            for key in ("description","og:description","og:title","og:url","twitter:title"):
                tag=soup.find("meta",attrs={"name":key}) or soup.find("meta",attrs={"property":key})
                if tag and tag.get("content"):
                    val=tag["content"].strip()
                    if key in ("description","og:description"): description=val[:500]
                    if key=="og:url": urls.add(urljoin(final,val))
                    if "pixeldrain.com" in val.lower(): urls.add(val)
            for tag in soup.find_all(["a","iframe","img","source","form"]):
                for attr in ("href","src","action"):
                    val=tag.get(attr)
                    if val:
                        absolute=urljoin(final,val.strip())
                        if urlparse(absolute).scheme in ("http","https"): urls.add(absolute)
            text=soup.get_text(" ",strip=True)
            import re
            for match in re.findall(r'(?i)(?:pixeldrain\.com/(?:u|api/file)/)([A-Za-z0-9_-]{5,})',text):
                identifiers.add("Pixeldrain: "+match)
            for u in list(urls):
                for match in re.findall(r'(?i)pixeldrain\.com/(?:u|api/file)/([A-Za-z0-9_-]{5,})',u):
                    identifiers.add("Pixeldrain: "+match)
        return jsonify(final_url=final,redirects=redirects,title=title,description=description,
                       urls=sorted(urls)[:150],identifiers=sorted(identifiers))
    except Exception as e:
        return jsonify(error=str(e)),400

if __name__=="__main__":
    app.run(host="0.0.0.0",port=5000)
