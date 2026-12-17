#![cfg(target_os = "linux")]

use dcq::{
    storage::{DeviceMeasurement, MeasurementService, StorageMount, StoragePolicy},
    validate_cert_profiles_source_of_truth_dir as validate,
};
use sha2::{Digest, Sha256};
use std::{fs, os::unix::fs::symlink, process::Command};

#[test]
fn installed_profile_remains_bound_to_the_executable() {
    let home = tempfile::tempdir().unwrap();
    let release = home.path().join("release");
    let active = home.path().join("active");
    fs::create_dir_all(release.join("bin")).unwrap();
    fs::create_dir_all(release.join("profiles")).unwrap();
    symlink(&release, &active).unwrap();
    let child = release.join("bin/check");
    fs::copy(std::env::current_exe().unwrap(), &child).unwrap();
    let result = Command::new(&child)
        .current_dir(home.path())
        .args(["--ignored", "--exact", "installed_child", "--nocapture"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result);
    assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
}

#[test]
#[ignore = "the parent installs this executable in a temporary release"]
fn installed_child() {
    let home = std::env::current_dir().unwrap();
    assert_eq!(
        std::env::current_exe().unwrap(),
        home.join("release/bin/check")
    );
    let active = home.join("active");
    let dir = active.join("profiles");
    let file = dir.join("dcq_storage_profiles.v1.json");
    let bytes = b"{\"profiles\":[]}";
    fs::write(&file, bytes).unwrap();
    let digest = format!("{:x}", Sha256::digest(bytes));
    let policy = Box::leak(Box::new(StoragePolicy {
        active_release: active.to_str().unwrap().to_owned().leak(),
        profile_relative: "profiles/dcq_storage_profiles.v1.json",
        profile_sha256: digest.leak(),
        profile_id: "example",
        service: "test.service",
        receipt_dir: "receipts",
        receipt_schema: "test",
        probe_id: "disk",
        calibration_relative: "test.json",
        calibration_digest: || None,
        measurement: |_, _, _| Err("not measured"),
        retention_floor_seconds: || 172800,
    }));
    dcq::storage::install(policy).unwrap();
    dcq::storage::install(policy).unwrap();
    validate(&dir).unwrap();
    let proc = home.join("process");
    let service = proc.join("root/sys/fs/cgroup/system.slice/test.service");
    fs::create_dir_all(&service).unwrap();
    fs::write(proc.join("cgroup"), "0::/system.slice/test.service\n").unwrap();
    fs::write(proc.join("status"), "Cpus_allowed_list: 2-3\n").unwrap();
    fs::write(proc.join("limits"), "Max open files 1024 2048 files\n").unwrap();
    fs::write(service.join("cpu.max"), "max 100000").unwrap();
    let initial = dcq::observe_calibration_service(&proc).unwrap();
    fs::write(service.join("cpu.max"), "20000 100000").unwrap();
    assert_ne!(dcq::observe_calibration_service(&proc).unwrap(), initial);
    fs::write(proc.join("cgroup"), "0::/system.slice/other.service\n").unwrap();
    assert!(dcq::observe_calibration_service(&proc).is_err());
    fs::write(&file, b"changed").unwrap();
    assert!(validate(&dir).is_err());
    fs::rename(&file, dir.join("moved")).unwrap();
    fs::write(dir.join("moved"), bytes).unwrap();
    symlink("moved", &file).unwrap();
    assert!(validate(&dir).is_err());
    fs::remove_file(&file).unwrap();
    fs::write(&file, bytes).unwrap();
    validate(&dir).unwrap();
    fs::create_dir_all("replacement/profiles").unwrap();
    fs::copy(&file, "replacement/profiles/dcq_storage_profiles.v1.json").unwrap();
    fs::remove_file(&active).unwrap();
    symlink("replacement", &active).unwrap();
    assert!(validate(&dir).is_err());
}

#[test]
fn mount_replacement_invalidates_measurement() {
    let mut mount = StorageMount {
        profile_id: "example".into(),
        profile_file_sha256: "profile".into(),
        boot_id: "boot".into(),
        namespace_inode: 1,
        mount_id: 5,
        filesystem: "ext4".into(),
        filesystem_device: 4,
        filesystem_uuid: "uuid".into(),
        options: vec![],
        disk_device: 2,
        disk_sequence: 3,
        flush: (),
    };
    let m = DeviceMeasurement {
        boot_id: mount.boot_id.clone(),
        filesystem_uuid: mount.filesystem_uuid.clone(),
        filesystem_device: 4,
        disk_device: 2,
        disk_sequence: 3,
        profile_sha256: mount.profile_file_sha256.clone(),
        measured_through_unix_ns: 1,
        service: MeasurementService {
            cpu_affinity: vec![0],
            cgroup_limits: Default::default(),
            ancestor_inodes: [1, 2],
            open_file_limits: [512, 1024],
        },
    };
    assert!(m.matches_mount(&mount));
    mount.disk_sequence += 1;
    assert!(!m.matches_mount(&mount));
    mount.disk_sequence -= 1;
    mount.filesystem_uuid.push('a');
    assert!(!m.matches_mount(&mount));
}
