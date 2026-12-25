"""Build the Windows x64 portable folder, self-test it, and write the Release asset."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src'
VERSION='2.9.0'
NAME='ClaudeNetworkMonitor'
OUT=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else ROOT/'dist'
BUILD=OUT/'intermediate'
FOLDER=OUT/'bin'/NAME
ASSET=OUT/f'{NAME}-{VERSION}-windows-x64.zip'

def check_app(folder):
    env=os.environ.copy()
    env['PATH']=os.pathsep.join([str(Path(os.environ['SystemRoot'])/'System32'),os.environ['SystemRoot']])
    for key in ('PYTHONHOME','PYTHONPATH','VIRTUAL_ENV'):env.pop(key,None)
    proc=subprocess.run([str(folder/(NAME+'.exe')),'--offline-check'],cwd=OUT,env=env,timeout=65)
    if proc.returncode: raise SystemExit(f'Offline smoke check failed with {proc.returncode}')

def freeze():
    if sys.platform!='win32' or sys.maxsize<=2**32: raise SystemExit('Use Windows x64 and Python 3.12 x64')
    if FOLDER.exists(): raise SystemExit('Please use an empty build directory')
    BUILD.mkdir(parents=True,exist_ok=True)
    icon=SRC/'network.ico'
    # Do not let unrelated programs on the build machine supply DLLs.
    env=os.environ.copy()
    env["PATH"]=os.pathsep.join([str(Path(sys.executable).parent),sys.base_prefix,
                                str(Path(sys.base_prefix)/"DLLs"),
                                str(Path(os.environ["SystemRoot"])/"System32"),os.environ["SystemRoot"]])
    subprocess.run([sys.executable,'-I','-m','PyInstaller','--onedir','--windowed',
                    '--log-level','WARN','--noupx','--name',NAME,
                    '--specpath',str(BUILD),'--workpath',str(BUILD/'obj'),
                    '--distpath',str(OUT/'bin'),'--paths',str(SRC),
                    '--icon',str(icon),'--add-data',str(icon)+os.pathsep+'.',
                    str(SRC/'desktop.pyw')],cwd=ROOT,env=env,check=True)
    check_app(FOLDER)

def package():
    for name in ('先读我.txt','Rollback.cmd','THIRD_PARTY.md'):
        shutil.copyfile(ROOT/'docs'/name,FOLDER/name)
    notices=FOLDER/'licenses'
    notices.mkdir(exist_ok=True)
    shutil.copyfile(Path(sys.base_prefix)/'LICENSE.txt',notices/'Python.txt')
    for library in ('tk8.6','tcl8.6'):
        f=Path(sys.base_prefix)/'tcl'/library/'license.terms'
        if f.exists(): shutil.copyfile(f,notices/(library+'.txt'))
    for file in (ROOT/'docs'/'notices').glob('*.txt'):
        shutil.copyfile(file,notices/file.name)
    prefix=ASSET.stem
    with zipfile.ZipFile(ASSET,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for f in sorted(FOLDER.rglob('*')):
            if not f.is_file(): continue
            if f.suffix.lower() in ('.yaml','.yml','.jsonl','.log','.pfx','.p12','.lnk') or f.name in ('settings.json','paths.json','protected-paths.json'):
                raise ValueError('Unexpected file in bundle: '+f.name)
            z.write(f,prefix+'/'+f.relative_to(FOLDER).as_posix())
    with zipfile.ZipFile(ASSET) as z:
        if z.testzip() is not None: raise ValueError('Broken zip')
    checksum=hashlib.sha256(ASSET.read_bytes()).hexdigest()
    (OUT/'SHA256SUMS.txt').write_text(checksum+'  '+ASSET.name+'\n',encoding='ascii')
    print('PASS',ASSET.name,ASSET.stat().st_size,checksum)

if __name__=='__main__':
    freeze()
    package()
