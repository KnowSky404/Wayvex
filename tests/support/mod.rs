use std::{
    ffi::OsStr,
    fs::{self, File},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

// One file per directory, even when parallel cases need the same literal name.
pub struct Fixture(PathBuf);

impl Fixture {
    pub fn new(name: &str, contents: impl AsRef<[u8]>) -> Self {
        assert_eq!(Path::new(name).file_name(), Some(OsStr::new(name)));
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
        for _ in 0..128 {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = root.join(format!("wayvex-{}-{id}", std::process::id()));
            match fs::create_dir(&dir) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create fixture directory {dir:?}: {e}"),
            }
            let path = dir.join(name);
            let file = File::create_new(&path).unwrap_or_else(|e| {
                let _ = fs::remove_dir(&dir);
                panic!("create fixture {path:?}: {e}");
            });
            // Claim the file only after exclusive creation. Close it before cleanup
            // even if writing the fixture panics.
            let fixture = Self(path);
            let mut writer = file;
            writer.write_all(contents.as_ref()).unwrap();
            return fixture;
        }
        panic!("could not reserve a fixture directory in {root:?}");
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Never recursively delete a directory or mask an assertion failure.
        let result =
            fs::remove_file(&self.0).and_then(|()| fs::remove_dir(self.0.parent().unwrap()));
        if let Err(e) = result
            && !std::thread::panicking()
        {
            panic!("clean up fixture {:?}: {e}", self.0);
        }
    }
}
