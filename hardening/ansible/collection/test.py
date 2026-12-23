import atexit
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

from conf import partitions, remediation
from lib import ansible, metadata, oscap, results, util, versions, virt

# Replicate the downstream (RPM) build of the RHEL hardening Ansible collection.
# See the 'build_hardening_collection' parts of the downstream spec:
# https://gitlab.com/redhat/centos-stream/rpms/scap-security-guide/-/blob/d647111af1cdb1f295bbc6693ec44bd21dfe0d2b/scap-security-guide.spec
# The values below mirror the spec and need to be kept in sync with it.
COLLECTION_PRODUCTS = ["rhel8", "rhel9", "rhel10"]  # %collection_products
COLLECTION_NAMESPACE = "redhat"  # %collection_namespace
COLLECTION_NAME = "rhel_hardening_roles"  # %collection_name
COMMUNITY_GENERAL_VERSION = "11.2.1"  # %community_general_version (Source1)
ANSIBLE_POSIX_VERSION = "2.2.0"  # %ansible_posix_version (Source2)

DOWNSTREAM_CMAKE_OPTS = {
    "CMAKE_BUILD_TYPE:STRING": "Release",
    "SSG_PRODUCT_DEFAULT:BOOL": "OFF",
    **{f"SSG_PRODUCT_{product.upper()}:BOOL": "ON" for product in COLLECTION_PRODUCTS},
    "SSG_ANSIBLE_PLAYBOOKS_ENABLED:BOOL": "ON",
    "SSG_ANSIBLE_PLAYBOOKS_PER_RULE_ENABLED:BOOL": "OFF",
    "SSG_BASH_SCRIPTS_ENABLED:BOOL": "OFF",
    "SSG_SEPARATE_SCAP_FILES_ENABLED:BOOL": "OFF",
    "SSG_BUILD_DISA_DELTA_FILES:BOOL": "OFF",
    "SSG_CENTOS_DERIVATIVES_ENABLED:BOOL": "OFF",
    "SSG_SCAP_VALIDATION_ENABLED:BOOL": "OFF",
    "SSG_LINKCHECKER_VALIDATION_ENABLED:BOOL": "OFF",
    "SSG_OVAL_SCHEMATRON_VALIDATION_ENABLED:BOOL": "OFF",
    "SSG_SHELLCHECK_BASH_FIXES_VALIDATION_ENABLED:BOOL": "OFF",
    "SSG_BATS_TESTS_ENABLED:BOOL": "OFF",
}


def content_version(content_dir):
    """Return the 'X.Y.Z' version of the content source, from CMakeLists.txt."""
    cmake_text = (content_dir / "CMakeLists.txt").read_text()
    parts = (
        re.search(rf"set\({name} (\d+)\)", cmake_text).group(1)
        for name in ("SSG_MAJOR_VERSION", "SSG_MINOR_VERSION", "SSG_PATCH_VERSION")
    )
    return ".".join(parts)


def build_collection(content_dir, venv_python, generator_opts):
    """
    Build the collection the same way the downstream RPM does, and return
    a tuple of (directory holding the generated 'ansible_collections' tree,
    datastream of the current product).
    """
    build_dir = content_dir / util.CONTENT_BUILD_DIR

    # Prepare the build (cmake) without running the full default build, then
    # build only the targets the downstream collection build needs.
    # - like the spec, use Ninja, which (unlike the top level of a CMake
    #   generated Makefile) builds all the requested targets in parallel
    # - the playbook targets depend on the datastream targets, so this also
    #   builds the current product datastream, needed for the scan
    os.environ["CMAKE_GENERATOR"] = "Ninja"
    util.build_content(content_dir, DOWNSTREAM_CMAKE_OPTS, make=False)
    util.subprocess_run(
        ["ninja", *(f"generate-all-profile-playbooks-{p}" for p in COLLECTION_PRODUCTS)],
        cwd=build_dir, check=True, stderr=subprocess.PIPE,
    )

    # the content scripts run with cwd=content_dir, so all paths passed
    # to them must be absolute, and 'ssg' they import comes from the
    # content sources via PYTHONPATH
    existing_pypath = os.environ.get("PYTHONPATH", "")
    new_pypath = os.pathsep.join(filter(None, [str(content_dir), existing_pypath]))
    env = os.environ | {"PYTHONPATH": new_pypath}

    roles_workdir = Path.cwd() / "ansible-roles"
    role_args = []
    for p in COLLECTION_PRODUCTS:
        product_roles = roles_workdir / p
        util.subprocess_run(
            [
                venv_python, "utils/ansible_playbook_to_role.py",
                "--build-playbooks-dir", build_dir / "ansible",
                "--dry-run", product_roles,
                "--product", p,
            ],
            cwd=content_dir, env=env, check=True, stderr=subprocess.PIPE,
        )
        role_args += ["--roles-dir", product_roles]

    collection_dir = Path.cwd() / "collection"
    util.subprocess_run(
        [
            venv_python, "utils/ansible_roles_to_collection.py",
            *role_args,
            "--community-general-version", COMMUNITY_GENERAL_VERSION,
            *generator_opts,
            "--output-dir", collection_dir,
            "--target", "hub",
            "--collection", COLLECTION_NAME,
        ],
        cwd=content_dir, env=env, check=True, stderr=subprocess.PIPE,
    )

    datastream = util.get_datastream(content_dir=content_dir)
    return collection_dir, datastream


def use_collection(collection_dir, deps_dir, venv_bin):
    """
    Make the generated collection (and only it, plus any of its declared
    external dependencies, pinned to downstream versions) visible to Ansible,
    so that no unrelated collection installation (rhc-worker-playbook,
    /usr/share/ansible/collections, ~/.ansible, Python sys.path, ...) can
    substitute for modules that should be bundled in the collection.
    """
    collection_root = (
        collection_dir / "ansible_collections" / COLLECTION_NAMESPACE / COLLECTION_NAME
    )
    galaxy_yml = yaml.safe_load((collection_root / "galaxy.yml").read_text())
    pins = {"ansible.posix": ANSIBLE_POSIX_VERSION}
    deps = [
        f"{name}:{pins.get(name, spec)}"
        for name, spec in (galaxy_yml.get("dependencies") or {}).items()
    ]
    if deps:
        util.log(f"installing external collection dependencies: {deps}")
        util.subprocess_run(
            [venv_bin / "ansible-galaxy", "collection", "install", "-p", deps_dir, *deps],
            check=True, stderr=subprocess.PIPE,
        )

    os.environ["ANSIBLE_COLLECTIONS_PATH"] = os.pathsep.join([str(collection_dir), str(deps_dir)])
    os.environ["ANSIBLE_COLLECTIONS_SCAN_SYS_PATH"] = "False"
    # fail instead of just warning if the collection's 'requires_ansible'
    # (meta/runtime.yml) is not satisfied by the controller
    os.environ["ANSIBLE_COLLECTIONS_ON_ANSIBLE_VERSION_MISMATCH"] = "error"
    return collection_root


profile = util.get_test_name().rpartition("/")[2]
product = f"rhel{versions.rhel.major}"
role_name = f"{product}_{profile.replace('-', '_')}"
role = f"{COLLECTION_NAMESPACE}.{COLLECTION_NAME}.{role_name}"

# The content is built with downstream-specific options and only specific
# targets, so it must not be shared with other tests.
# The content 'utils/' scripts and the Ansible controller run in an isolated
# venv, like the ansible-lint test does, so nothing pip-installed can interfere
# with the system python and other tests. pip is available for CONTEST_PYTHON
# via the standard package set (see main.fmf).
with (
    util.get_source_content(exclusive=True) as content_dir,
    tempfile.TemporaryDirectory() as venv_dir,
):
    venv_bin = Path(venv_dir) / "bin"
    venv_python = venv_bin / "python"
    util.subprocess_run([sys.executable, "-m", "venv", venv_dir], check=True)
    util.subprocess_run(
        [venv_python, "-m", "pip", "install", "jinja2", "pyyaml>=5.1"],
        check=True,
    )

    # skip (before building content or provisioning a guest) if the content
    # source cannot generate the collection the way downstream does - the
    # downstream spec builds it only since 0.1.83, which added '--target hub'
    gen_help = util.subprocess_run(
        [venv_python, "utils/ansible_roles_to_collection.py", "--help"],
        cwd=content_dir, env=os.environ | {"PYTHONPATH": str(content_dir)},
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    if gen_help.returncode != 0 or "--target" not in gen_help.stdout:
        results.report_and_exit(
            "skip", note="content source cannot generate the Automation Hub collection",
        )

    # pass the same inputs as the spec, where supported by the generator
    generator_opts = []
    # the downstream 'ansible-posix-vendoring.patch' (applied to SRPM sources)
    # vendors ansible.posix modules into the collection - without it, ansible.posix
    # remains an external dependency, see use_collection()
    if "--ansible-posix-version" in gen_help.stdout:
        generator_opts += ["--ansible-posix-version", ANSIBLE_POSIX_VERSION]
    else:
        util.log("collection generator does not vendor ansible.posix (unpatched source)")
    # Hub requires >= 1.0.0, the spec maps 0.x.y to 1.x.y
    if "--version" in gen_help.stdout:
        version = re.sub(r"^0\.", "1.", content_version(content_dir))
        generator_opts += ["--version", version]

    # use the minimum ansible-core the collection declares as the controller,
    # instead of the host one, which can be older (ie. 2.14 on RHEL-9)
    # - newer ansible-core versions dropped support for managing python 3.6
    #   (RHEL-8) guests, the minimum still supports them
    ret = util.subprocess_run(
        [venv_python, "-c", "from ssg.constants import min_ansible_version as v; print(v)"],
        env=os.environ | {"PYTHONPATH": str(content_dir)},
        check=True, stdout=subprocess.PIPE, text=True,
    )
    min_ansible = ret.stdout.strip()
    util.subprocess_run(
        [venv_python, "-m", "pip", "install", f"ansible-core~={min_ansible}.0"],
        check=True,
    )

    collection_dir, datastream = build_collection(content_dir, venv_python, generator_opts)
    collection_root = use_collection(collection_dir, Path.cwd() / "collection-deps", venv_bin)
    if not (collection_root / "roles" / role_name).is_dir():
        raise RuntimeError(f"profile role {role} was not generated in the collection")

    # waivers (ie. 'no_remediation') must look at the datastream we scan with,
    # not the installed RPM or (with CONTEST_CONTENT) the shared content build
    oscap.set_global_ds(datastream)

    virt.Host.setup()

    guest_tag = virt.calculate_guest_tag(metadata.tags())
    g = virt.Guest(guest_tag)

    if not g.is_installed():
        ks = virt.Kickstart(partitions=partitions.partitions)
        g.install(
            kickstart=ks,
            kernel_args=["fips=1"] if "fips" in metadata.tags() else None,
        )

    g.prepare_for_snapshot()
    atexit.register(g.cleanup_snapshot)

    # the VM guest ssh code doesn't use $HOME/.known_hosts, so Ansible blocks
    # on trying to accept its ssh key - tell it to ignore this
    os.environ["ANSIBLE_HOST_KEY_CHECKING"] = "False"

    with g.snapshotted():
        # the content has SCE checks (always enabled for RHEL products) - without
        # the SCE engine, they would be 'notchecked' and reported as 'skip'
        # - install it inside the snapshot, as the base guest can be shared
        #   with (and installed by) other tests
        g.ssh("dnf", "-y", "install", "openscap-engine-sce", check=True)

        # a plain playbook that pulls in the collection role, as downstream
        # users would do
        playbook = Path("playbook.yml")
        playbook.write_text(
            "---\n"
            "- hosts: all\n"
            "  roles:\n"
            f"    - {role}\n",
        )

        skip_tags = ",".join(remediation.excludes())
        skip_tags_arg = ["--skip-tags", skip_tags] if skip_tags else []
        ansible_cmd = [
            venv_bin / "ansible-playbook", "-v", "-i", f"{g.ipaddr},",
            "-u", virt.GUEST_SSH_USER, "-c", "ssh", "-e", f"ansible_port={g.port}",
            "--private-key", g.ssh_keyfile_path,
            *skip_tags_arg,
            playbook,
        ]
        proc, lines = util.subprocess_stream(ansible_cmd, stderr=subprocess.STDOUT)
        ansible.report_from_output(lines, to_file="ansible-playbook.log")
        if proc.returncode != 0:
            results.report_and_exit("fail", note=f"ansible-playbook failed with {proc.returncode}")
        g.soft_reboot()

        # scan the remediated system
        g.copy_to(datastream, "scan-ds.xml")
        proc, lines = g.ssh_stream(
            f"oscap xccdf eval --profile {profile} --progress --report report.html"
            f" --results-arf scan-arf.xml scan-ds.xml",
        )
        oscap.report_from_verbose(lines, to_file="oscap.log")
        if proc.returncode not in [0, 2]:
            raise RuntimeError(f"post-reboot oscap failed unexpectedly with {proc.returncode}")

        g.copy_from("report.html")
        g.copy_from("scan-arf.xml")

results.report_and_exit(logs=["report.html", "scan-arf.xml"])
