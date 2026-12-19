"""Host architecture resolution for OCI image verification.

Both image verifiers (browser_image, release_target_oci) resolve the host
architecture the same way so a multi-architecture index means exactly one
runnable image per host. install.py cannot be imported here: it refuses
non-amd64 hosts at module import time, which is the gate the arm64 port
flips separately. Keep this module dependency-free and import-safe everywhere.
"""
import platform

# platform.machine() names to the OCI architecture keys image indexes use.
# Same mapping as install.HOST_ARCHES; duplicated deliberately because
# install.py is not import-safe on the architectures this port targets.
HOST_ARCHES = {'x86_64': 'amd64', 'amd64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}


def host_arch(machine=None):
    """The OCI architecture key of this Linux host, or None where no pinned
    binaries exist. Verification treats None as fatal: an unknown host can
    never resolve an index entry it was not built for."""
    if platform.system() != 'Linux':
        return None
    return HOST_ARCHES.get(machine or platform.machine())
