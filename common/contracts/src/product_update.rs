//! Update decisions shared by the installer and the device operation.

use alloc::{collections::BTreeSet, string::String, vec, vec::Vec};
use semver::Version;
use serde::{Deserialize, Serialize};

use crate::release::{classify, Activation};

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProductActivationClass {
    PackageInstaller,
    AgentGeneration,
    NativeRuntime,
    RestoreAuthority,
    Init,
    MetadataOnly,
}

pub fn verify_transition(active: &str, candidate: &str, allow_equal: bool) -> Result<(), String> {
    let active = Version::parse(active).map_err(|_| "installed product version is invalid")?;
    let candidate = Version::parse(candidate).map_err(|_| "candidate product version is invalid")?;
    if candidate.pre.is_empty() != active.pre.is_empty()
        || candidate < active
        || (!allow_equal && candidate == active)
    {
        return Err(if allow_equal {
            "offline product candidate is below the active version or changes the release channel"
        } else {
            "product candidate is not newer in the active channel"
        }
        .into());
    }
    Ok(())
}

pub fn offline_changes<'a, T>(
    active: &[T],
    candidate: &'a [T],
    reapply: bool,
    identity: impl Fn(&T) -> (&str, u64, &str),
) -> Result<Vec<&'a T>, String> {
    const RESTORE: &str = "voboost-restore";
    let previous: alloc::collections::BTreeMap<_, _> = active
        .iter()
        .map(|artifact| {
            let (file, size, digest) = identity(artifact);
            (file, (size, digest))
        })
        .collect();
    if reapply {
        let expected = previous.get(RESTORE).copied();
        let next = candidate.iter().find_map(|artifact| {
            let (file, size, digest) = identity(artifact);
            (file == RESTORE).then_some((size, digest))
        });
        if expected.is_none() || expected != next {
            return Err("reinstall requires the preinstalled stable restore helper".into());
        }
    }
    Ok(candidate
        .iter()
        .filter(|artifact| {
            let (file, size, digest) = identity(artifact);
            (reapply && file != RESTORE) || previous.get(file) != Some(&(size, digest))
        })
        .collect())
}

pub fn activation_classes(files: &[&str]) -> Result<Vec<ProductActivationClass>, String> {
    use ProductActivationClass as Class;
    if files.is_empty() {
        return Ok(vec![Class::MetadataOnly]);
    }
    let mut classes = BTreeSet::new();
    for file in files {
        let (_, activation, _) = classify(file)?;
        classes.insert(match activation {
            Activation::PackageInstaller => Class::PackageInstaller,
            Activation::AgentGeneration => Class::AgentGeneration,
            Activation::NativeRuntime => Class::NativeRuntime,
            Activation::RestoreAuthority => Class::RestoreAuthority,
            Activation::Init => Class::Init,
        });
    }
    Ok(classes.into_iter().collect())
}

pub fn is_generation_only_plan(classes: &[ProductActivationClass]) -> bool {
    use ProductActivationClass as Class;
    classes.contains(&Class::AgentGeneration)
        && classes
            .iter()
            .all(|class| matches!(class, Class::AgentGeneration | Class::RestoreAuthority))
}

pub fn is_apk_only_plan(files: &[&str], classes: &[ProductActivationClass]) -> bool {
    use ProductActivationClass as Class;
    classes.contains(&Class::PackageInstaller)
        && files.len() == 3
        && files.contains(&"voboost-app.apk")
        && has_restore_pair(files)
}

pub fn is_native_plan(files: &[&str], classes: &[ProductActivationClass]) -> bool {
    use ProductActivationClass as Class;
    classes.contains(&Class::NativeRuntime)
        && !classes.contains(&Class::Init)
        && !classes.contains(&Class::MetadataOnly)
        && !files.contains(&"voboost-selinux")
        && has_restore_pair(files)
}

pub fn is_system_plan(files: &[&str], classes: &[ProductActivationClass]) -> bool {
    !classes.contains(&ProductActivationClass::MetadataOnly)
        && (files.contains(&"voboost.rc") || files.contains(&"voboost-selinux"))
        && has_restore_pair(files)
}

pub fn verify_offline_plan(files: &[&str]) -> Result<(), String> {
    let classes = activation_classes(files)?;
    if is_generation_only_plan(&classes)
        || is_apk_only_plan(files, &classes)
        || is_native_plan(files, &classes)
        || is_system_plan(files, &classes)
    {
        return Ok(());
    }
    Err("This package cannot update the installed product in place. Use a clean installation.".into())
}

fn has_restore_pair(files: &[&str]) -> bool {
    files.contains(&crate::release::RESTORE_NAME)
        && files.contains(&crate::release::RESTORE_SIGNATURE_NAME)
}
