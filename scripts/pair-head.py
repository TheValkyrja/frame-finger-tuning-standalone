"""Run only via the authenticated initial setup channel. Result is private."""
import time, subprocess as sp,sys,socket,os,tempfile,ssl,base64,re,json,shutil
from pathlib import Path
os.umask(0o077)
home=Path.home()
base=home/'.local/share/framecurl-auto'
unit=home/'.config/systemd/user/framecurl-auto.service'
def save(p,data):
    with tempfile.NamedTemporaryFile(dir=p.parent,delete=False) as f:f.write(data)
    os.replace(f.name,p)
def pairing_command(step,args,**options):
    start=time.monotonic()
    code,reason=1,'failed'
    try:
        result=sp.run(args,timeout=25,**options)
        code=result.returncode
        reason='ok' if not code else 'failed'
        return result
    except sp.CalledProcessError as err:
        code=err.returncode
        raise
    except sp.TimeoutExpired:
        code,reason=124,'timeout'
        raise
    except OSError as err:
        code,reason=err.errno or 1,'os'
        raise
    finally:
        print('FFT1',step,code,int((time.monotonic()-start)*1000),reason,file=sys.stderr,flush=True)
def service(*args,check=True):
    pairing_command('service-'+args[0],['systemctl','--user',*args],check=check,stdout=sp.DEVNULL)
def install(ident,host,sender,report=False):
    if not re.fullmatch('[0-9a-f]{32}',ident):raise ValueError('Invalid pair id')
    if not (home/'.local/share/frame-finger-release/selection.json').is_file():raise RuntimeError('Install Frame Finger Tuning first')
    if os.getuid()==0 or base.resolve()!=base or unit.is_symlink():raise RuntimeError('Invalid install account or path')
    if unit.exists() and '# FrameCurlAuto v1' not in unit.read_text():raise RuntimeError('Unexpected service')
    base.mkdir(parents=True,exist_ok=True,mode=0o700)
    (base/'pairs').mkdir(exist_ok=True,mode=0o700)
    if not (base/'leaf.pem').is_file() or not (base/'leaf.key').is_file() or pairing_command('cert-check',['openssl','x509','-in',str(base/'leaf.pem'),'-checkend','86400','-noout'],stdout=sp.DEVNULL).returncode:
        with tempfile.TemporaryDirectory(dir=base) as tmp:
            t=Path(tmp)
            pairing_command('cert-generate',['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-noenc','-keyout',str(t/'leaf.key'),'-out',str(t/'leaf.pem'),'-days','1825','-subj','/CN=framecurl.local','-addext','subjectAltName=DNS:framecurl.local','-addext','basicConstraints=critical,CA:FALSE','-addext','extendedKeyUsage=serverAuth'],check=True,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
            for n in ('leaf.pem','leaf.key'):os.replace(t/n,base/n)
    if not (base/'port').exists():
        with socket.socket() as s:
            s.bind(('',0));save(base/'port',str(s.getsockname()[1]).encode())
    port=int((base/'port').read_text())
    compile(host,'auto-host.py','exec');compile(sender,'send-hand.py','exec')
    save(base/'auto-host.py',host.encode());save(base/'send-hand.py',sender.encode())
    unit.parent.mkdir(parents=True,exist_ok=True)
    save(unit,b'''# FrameCurlAuto v1
[Unit]
Description=Frame Finger Tuning - paired Steam Link hand relay
After=steamvr.service
PartOf=steamvr.service
[Service]
Type=simple
ExecStart=/usr/bin/python3 -B %h/.local/share/framecurl-auto/auto-host.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
UMask=0077
[Install]
WantedBy=steamvr.service
''')
    keypath=base/'pairs'/ident
    created=False
    try:
        try:
            with keypath.open('xb') as stream:
                created=True
                stream.write(os.urandom(32))
        except FileExistsError:
            if keypath.is_symlink() or keypath.stat().st_size!=32:raise ValueError('Invalid pair file')
        service('daemon-reload');service('enable',unit.name);service('restart',unit.name)
        service('is-active','--quiet',unit.name)
        cert=ssl.PEM_cert_to_DER_cert((base/'leaf.pem').read_text())
        reply=dict(port=port,cert=list(cert),key=list(keypath.read_bytes()),id=ident,hostname=socket.gethostname().split('.')[0]+'.local')
        if report:reply['created']=created
        print(json.dumps(reply),flush=True)
    except Exception:
        if created and report:keypath.unlink(missing_ok=True)
        raise
def unpair(ident):
    if not re.fullmatch('[0-9a-f]{32}',ident):raise ValueError('Invalid pair id')
    (base/'pairs'/ident).unlink(missing_ok=True)
    if unit.exists() and '# FrameCurlAuto v1' in unit.read_text() and not any((base/'pairs').glob('*')):
        service('disable','--now',unit.name)
        unit.unlink();service('daemon-reload')
        for n in ['leaf.pem','leaf.key','port','auto-host.py','send-hand.py']:(base/n).unlink(missing_ok=True)
