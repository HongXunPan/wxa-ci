"""公开执行外壳的固定身份和交付白名单，不接受任意项目或命令。"""
import hashlib
import os
import plistlib
import re
import stat
import tarfile
import json
import zipfile
from pathlib import Path
from study_delivery import read_descriptor, validate_descriptor

ROOT = Path(__file__).resolve().parents[1]
CI_REPOSITORY = "HongXunPan/wxa-ci"
SOURCE_REPOSITORY = "HongXunPan/wechat-assistant"
WORKFLOW = ".github/workflows/macos.yml"
FILES = (
    "WeChatAssistant-demo-macos-x86_64.zip",
    "WCDBSyntheticProbe-macos-x86_64.tgz",
    "LiveFilesGuardProbe-macos-x86_64.tgz",
)
RESEARCH_ROLES = {
    "app": {"archive": "WeChatAssistant-demo-macos-x86_64.zip", "name": "WeChatAssistant",
            "identifier": "io.github.hongxunpan.wechat-assistant.demo", "disable_library_validation": False},
    "research": {"archive": "WeChatAssistantResearch-macos-x86_64.tgz", "name": "WeChatAssistantResearch",
                 "identifier": "io.github.hongxunpan.wechat-assistant.research-sample",
                 "disable_library_validation": False},
    "reader": {"archive": "SourceReaderCandidate-macos-x86_64.tgz", "name": "SourceReaderCandidate",
               "identifier": "io.github.hongxunpan.wechat-assistant.source-reader.candidate",
               "disable_library_validation": True},
}
MAX_FILE = 128 * 1024 * 1024
RESEARCH_CIPHER = "research-bundle.zip.age"
RESEARCH_ENVELOPE = "envelope.json"
MAX_RESEARCH_PLAIN = 2 * MAX_FILE + 64 * 1024
MAX_RESEARCH_CIPHER = 2 * MAX_FILE + 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def delivery_kind():
    kind = os.environ.get("WXA_DELIVERY_KIND", "offline")
    require(kind in ("offline", "research"), "交付档位不符")
    return kind


def delivery_files(kind):
    require(type(kind) is str and kind in ("offline", "research"), "交付档位不符")
    return FILES if kind == "offline" else tuple(item["archive"] for item in RESEARCH_ROLES.values())


def upload_files(kind):
    require(kind in ("offline", "research"), "上传档位不符")
    return (*FILES, "manifest.json") if kind == "offline" else (RESEARCH_CIPHER, RESEARCH_ENVELOPE)


def recipient_fingerprint(recipient):
    require(type(recipient) is str and re.fullmatch(r"age1[ac-hj-np-z02-9]{58}", recipient), "研究公钥格式不符")
    return hashlib.sha256((recipient + "\n").encode("ascii")).hexdigest()


def hex_digest(value, length):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{" + str(length) + "}", value) is not None


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "身份清单字段重复")
        result[key] = value
    return result


def validate_research_identity(value):
    require(type(value) is dict and set(value) == {"schema", "roles", "bindings"} and
            type(value["schema"]) is int and value["schema"] == 2, "研究身份格式不符")
    roles = value["roles"]
    require(type(roles) is dict and set(roles) == set(RESEARCH_ROLES), "研究角色不符")
    fields = {"name", "identifier", "architecture", "size", "sha256", "cdhash", "hardened_runtime",
              "disable_library_validation"}
    for key, expected in RESEARCH_ROLES.items():
        role = roles[key]
        require(type(role) is dict and set(role) == fields and
                all(role[name] == expected[name] for name in ("name", "identifier")) and
                role["architecture"] == "x86_64" and type(role["size"]) is int and 0 < role["size"] <= MAX_FILE and
                hex_digest(role["sha256"], 64) and hex_digest(role["cdhash"], 40) and
                role["hardened_runtime"] is True and
                role["disable_library_validation"] is expected["disable_library_validation"], "研究角色身份不符")
    bindings = value["bindings"]
    require(type(bindings) is dict and set(bindings) == {"app_cdhash", "research_cdhash"} and
            bindings["app_cdhash"] == roles["app"]["cdhash"] and bindings["research_cdhash"] == roles["research"]["cdhash"],
            "读取器配套绑定不符")
    return value


def inspect_research_archive(archive, role):
    member = archive.next()
    require(member is not None and member.isfile() and member.name == role["name"] and
            member.size == role["size"] and 0 < member.size <= MAX_FILE, "研究归档成员不符")
    value, count = hashlib.sha256(), 0
    with archive.extractfile(member) as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            value.update(block)
            count += len(block)
            require(count <= member.size, "研究成员超限")
    require(count == member.size and value.hexdigest() == role["sha256"] and archive.next() is None,
            "研究归档摘要、数量或大小不符")


def inspect_app_archive(archive, role):
    """只读核验当前 App 固定布局与主程序，不解包、不把清单视为执行批准。"""
    root = "WeChatAssistant.app/"
    directories = {root, root + "Contents/", root + "Contents/MacOS/", root + "Contents/_CodeSignature/"}
    programs = {"WeChatAssistant", "WeChatAssistantDemoReader", "WeChatAssistantIPCCheck", "WeChatAssistantIPCWorker"}
    files = {root + "Contents/MacOS/" + name for name in programs} | {
        root + "Contents/Info.plist", root + "Contents/PkgInfo", root + "Contents/_CodeSignature/CodeResources"}
    entries = archive.infolist()
    require(len(entries) == len(files | directories) and
            {item.filename for item in entries} == files | directories, "App 归档成员缺失、重复或多出")
    total = 0
    for item in entries:
        kind = stat.S_IFMT(item.external_attr >> 16)
        directory = item.filename in directories
        require(item.orig_filename == item.filename and item.is_dir() == directory and not item.flag_bits & 1 and
                kind in ((0, stat.S_IFDIR) if directory else (0, stat.S_IFREG)) and
                item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) and
                (item.file_size == 0 if directory else 0 < item.file_size <= MAX_FILE), "App 成员类型或大小不符")
        total += item.file_size
        require(total <= MAX_FILE, "App 展开总量超限")
    info_path = root + "Contents/Info.plist"
    require(archive.getinfo(info_path).file_size <= 16 * 1024, "App 属性表超限")
    info = plistlib.loads(archive.read(info_path))
    require(type(info) is dict and info.get("CFBundleIdentifier") == role["identifier"] and
            info.get("CFBundleExecutable") == role["name"] and info.get("CFBundlePackageType") == "APPL",
            "App 属性表与角色不符")
    main = root + "Contents/MacOS/" + role["name"]
    require(archive.getinfo(main).file_size == role["size"], "App 主程序大小不符")
    value, count = hashlib.sha256(), 0
    with archive.open(main) as source:
        header = source.read(32)
        require(len(header) == 32 and int.from_bytes(header[:4], "little") == 0xfeedfacf and
                int.from_bytes(header[4:8], "little") == 0x1000007 and
                int.from_bytes(header[12:16], "little") == 2, "App 主程序不是 Intel 可执行映像")
        value.update(header); count += len(header)
        for block in iter(lambda: source.read(1024 * 1024), b""):
            value.update(block); count += len(block)
            require(count <= role["size"], "App 主程序读取超限")
    require(count == role["size"] and value.hexdigest() == role["sha256"], "App 主程序摘要不符")


def inspect_research_payload(path, key, role):
    # 原 TGZ 仍执行唯一普通成员校验；App ZIP 复用同一固定布局检查，不落地解包。
    if key == "app":
        with zipfile.ZipFile(path) as archive:
            inspect_app_archive(archive, role)
    else:
        with tarfile.open(path, "r:gz") as archive:
            inspect_research_archive(archive, role)


def research_fields(build, include_study=False):
    require(type(include_study) is bool, "研究元数据预期必须显式")
    path = build / "research-identity.json"
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 8192, "研究身份文件不符")
    identity = validate_research_identity(json.loads(path.read_text(), object_pairs_hook=unique_object))
    for key, expected in RESEARCH_ROLES.items():
        inspect_research_payload(build / expected["archive"], key, identity["roles"][key])
    fields = {"schema": 3, "delivery": "research", "roles": identity["roles"], "bindings": identity["bindings"]}
    if include_study:
        fields.update(schema=4, study=read_descriptor(build))
    return fields


def validate_research_manifest(value, source_sha, ci, include_study=False):
    require(type(include_study) is bool, "研究元数据预期必须显式")
    fields = {"schema", "delivery", "source", "ci", "build", "files", "roles", "bindings"}
    if include_study:
        fields.add("study")
    require(type(value) is dict and set(value) == fields and
            type(value["schema"]) is int and value["schema"] == (4 if include_study else 3) and value["delivery"] == "research",
            "研究内层清单格式不符")
    if include_study:
        validate_descriptor(value["study"])
    require(value["source"] == {"repository": SOURCE_REPOSITORY, "sha": source_sha, "ref": "refs/heads/main"} and
            type(value["ci"]) is dict and type(value["ci"].get("run_id")) is int and
            type(value["ci"].get("run_attempt")) is int and value["ci"] == ci, "研究内层构建身份不符")
    validate_research_identity({"schema": 2, "roles": value["roles"], "bindings": value["bindings"]})
    build = value["build"]
    require(type(build) is dict and set(build) == {"architecture", "deployment", "xcode", "tests"} and
            build["architecture"] == "x86_64" and build["deployment"] == "13.0" and build["tests"] == "passed" and
            type(build["xcode"]) is str and re.fullmatch(r"Xcode 16\.4\nBuild version [A-Za-z0-9]+", build["xcode"]),
            "研究内层工具链或测试结论不符")
    files = value["files"]
    require(type(files) is list and len(files) == 3 and all(type(item) is dict and
            set(item) == {"name", "size", "sha256"} and item["name"] in delivery_files("research") and
            type(item["size"]) is int and 0 < item["size"] <= MAX_FILE and hex_digest(item["sha256"], 64)
            for item in files) and {item["name"] for item in files} == set(delivery_files("research")),
            "研究内层交付描述不符")
    require(sum(item["size"] for item in files) <= 2 * MAX_FILE, "研究内层文件总量超限")
    return value


def context():
    require(os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_OS") == "macOS" and
            os.environ.get("RUNNER_ARCH") == "X64" and os.geteuid() != 0,
            "仅允许普通用户 Intel macOS Actions 作业")
    require(os.environ.get("GITHUB_REPOSITORY") == CI_REPOSITORY and
            os.environ.get("GITHUB_REF") == "refs/heads/main" and
            os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and
            os.environ.get("GITHUB_WORKFLOW_REF") == CI_REPOSITORY + "/" + WORKFLOW + "@refs/heads/main",
            "公开执行身份不符")
    source = os.environ.get("WXA_SOURCE_SHA", "")
    workflow_sha = os.environ.get("GITHUB_SHA", "")
    run = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    require(re.fullmatch("[0-9a-f]{40}", source) and re.fullmatch("[0-9a-f]{40}", workflow_sha) and
            re.fullmatch("[1-9][0-9]*", run) and re.fullmatch("[1-9][0-9]*", attempt), "提交或运行标识不符")
    return source, {"repository": CI_REPOSITORY, "sha": workflow_sha,
                    "run_id": int(run), "run_attempt": int(attempt), "workflow": WORKFLOW}


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()
