"""Verify the single-platform baseline's original content-addressed graph."""
import hashlib
import json
import re
import os
import selectors
import signal
import subprocess
import time

from oci_platform import host_arch

DIGEST=re.compile(r'sha256:[a-f0-9]{64}')


def bounded_output(argv,limit,timeout=20):
    """Bound only captured OCI bytes, never the provider's own state files."""
    if type(limit) is not int or not 1<=limit<=64*1024*1024 or not 0<timeout<=20:
        raise ValueError('Bounded OCI read required')
    process=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,start_new_session=True)
    deadline=time.monotonic()+timeout;raw=bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout,selectors.EVENT_READ)
            while True:
                remaining=deadline-time.monotonic()
                if remaining<=0:raise ValueError('Original OCI content read timed out')
                if not selector.select(remaining):raise ValueError('Original OCI content read timed out')
                chunk=os.read(process.stdout.fileno(),min(65536,limit+1-len(raw)))
                if not chunk:break
                raw.extend(chunk)
                if len(raw)>limit:raise ValueError('Original OCI blob exceeded descriptor bound')
        # Observe completion without reaping: the PID must remain reserved until
        # its owned process group has been terminated during cleanup.
        while True:
            remaining=deadline-time.monotonic()
            if remaining<=0:raise ValueError('Original OCI content read timed out')
            status=os.waitid(os.P_PID,process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
            if status is not None:
                if status.si_code!=os.CLD_EXITED or status.si_status!=0:
                    raise ValueError('Original baseline OCI content unavailable')
                break
            time.sleep(min(.01,remaining))
        return bytes(raw)
    finally:
        # This command owns a new process group. Closing stdout and terminating
        # that group bounds stalled/oversized reads without touching the node.
        process.stdout.close()
        try:os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        process.wait(timeout=5)


def verify(reference,runtime,read,arch=None):
    if arch is None:
        arch=host_arch()
    if not arch:raise ValueError('Baseline host platform unsupported')
    cache={}
    def blob(digest,expected=None):
        if not isinstance(digest,str) or not DIGEST.fullmatch(digest):raise ValueError('Invalid original OCI digest')
        if expected is not None and (type(expected) is not int or not 1<=expected<=64*1024*1024):raise ValueError('OCI descriptor size exceeds baseline bound')
        if digest not in cache:
            raw=read(digest,expected or 128*1024)
            if not isinstance(raw,bytes) or len(raw)>64*1024*1024 or 'sha256:'+hashlib.sha256(raw).hexdigest()!=digest:raise ValueError('Original OCI content digest changed')
            cache[digest]=raw
        raw=cache[digest]
        if expected is not None and len(raw)!=expected:raise ValueError('Original OCI content size differs')
        return raw
    def document(digest):
        raw=blob(digest)
        if len(raw)>128*1024:raise ValueError('OCI document too large')
        return json.loads(raw)
    ref,run=document(reference),document(runtime)
    def manifest(digest,doc):
        if doc.get('schemaVersion')!=2:raise ValueError('Unsupported OCI schema')
        if 'manifests' not in doc:return digest,doc
        entries=doc['manifests']
        if not isinstance(entries,list) or not 1<=len(entries)<=8 or any(not isinstance(item,dict) for item in entries):raise ValueError('Original baseline index entries exceed bound')
        if len(entries)==1 and 'platform' not in entries[0]:
            # Legacy single-platform form: no descriptor platform; the image
            # configuration decides compatibility below.
            descriptor=entries[0]
        else:
            matches=[item for item in entries if item.get('platform',{}).get('os')=='linux' and item['platform'].get('architecture')==arch]
            if len(matches)!=1:raise ValueError('Original baseline carries no single image of this host platform')
            descriptor=matches[0]
        child=descriptor['digest'];raw=blob(child,descriptor['size']);result=json.loads(raw)
        if result.get('schemaVersion')!=2 or 'manifests' in result:raise ValueError('Nested OCI index rejected')
        return child,result
    ref_manifest,ref_doc=manifest(reference,ref);run_manifest,run_doc=manifest(runtime,run)
    if ref_manifest!=run_manifest or ref_doc!=run_doc:raise ValueError('Runtime image is not the original baseline manifest')
    config=ref_doc['config'];raw=blob(config['digest'],config['size']);platform=json.loads(raw)
    if platform.get('os')!='linux' or platform.get('architecture')!=arch:raise ValueError('Original baseline platform differs')
    layers=ref_doc['layers']
    if not isinstance(layers,list) or not 1<=len(layers)<=8:raise ValueError('Baseline layer count exceeds bound')
    for layer in layers:blob(layer['digest'],layer['size'])
    return {'version':'ai-sdlc.baseline-oci-binding/v1','referenceDigest':reference,'runtimeDigest':runtime,
        'manifestDigest':ref_manifest,'configurationDigest':config['digest'],
        'content':{key:len(value) for key,value in sorted(cache.items())},'allContentHashesVerified':True}
