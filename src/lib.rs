#[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
compile_error!("tinecell runs on x86_64 and aarch64 Linux. On other machines use ./run.sh");

mod sandbox;
mod files;
mod procs;
mod spawn;
mod tracee;

use pyo3::exceptions::{PyBufferError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyMemoryView, PyString};
use pyo3::{IntoPyObjectExt, ffi};
use pyo3_async_runtimes::tokio::future_into_py;
use std::collections::BTreeMap;
use std::ffi::{c_int, c_void};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

static LIVE: Mutex<Vec<Weak<sandbox::Orchestrator>>> = Mutex::new(Vec::new());

#[pyclass(frozen)]
struct Orchestrator {
    inner: Arc<sandbox::Orchestrator>,
    image: Arc<sandbox::Image>,
}

fn parse_image(image: &Bound<'_, PyAny>) -> PyResult<Arc<sandbox::Image>> {
    Ok(Arc::new(match image.getattr_opt("layers")? {
        Some(layers) => sandbox::Image {
            layers: layers.extract()?,
            pulled: true,
            env: image.getattr("env")?.extract()?,
            workdir: image.getattr("workdir")?.extract()?,
        },
        None => sandbox::Image { layers: vec![image.extract()?], pulled: false, env: BTreeMap::new(), workdir: "/".into() },
    }))
}

#[pymethods]
impl Orchestrator {
    #[new]
    #[pyo3(signature = (image, *, memory_mb=512, cpus=1.0, pids=128, total_memory_mb=None))]
    fn new(py: Python<'_>, image: &Bound<'_, PyAny>, memory_mb: u64, cpus: f64, pids: u64, total_memory_mb: Option<u64>) -> PyResult<Self> {
        if memory_mb == 0 || pids == 0 || !(cpus >= 0.01 && cpus.is_finite()) {
            return Err(PyValueError::new_err("memory_mb and pids must be positive and cpus at least 0.01"));
        }
        let total_memory = match total_memory_mb {
            Some(mb) => mb << 20,
            None => unsafe { (libc::sysconf(libc::_SC_PHYS_PAGES) * libc::sysconf(libc::_SC_PAGESIZE)) as u64 / 5 * 4 },
        };
        let limits = sandbox::Limits { memory: memory_mb << 20, cpus, pids, total_memory };
        let image = parse_image(image)?;
        let inner = py.detach(|| sandbox::Orchestrator::new(limits))?;
        let mut live = LIVE.lock().unwrap();
        live.retain(|w| w.strong_count() > 0);
        live.push(Arc::downgrade(&inner));
        Ok(Self { inner, image })
    }

    #[pyo3(signature = (image=None, *, live=false))]
    fn create<'py>(&self, py: Python<'py>, image: Option<&Bound<'py, PyAny>>, live: bool) -> PyResult<Bound<'py, PyAny>> {
        let (orch, image) = (self.inner.clone(), image.map_or_else(|| Ok(self.image.clone()), parse_image)?);
        future_into_py(py, async move {
            let sb = tokio::task::spawn_blocking(move || orch.create(image, live)).await.map_err(std::io::Error::from)??;
            Ok(Sandbox(Arc::new(sb)))
        })
    }

    fn close(&self, py: Python<'_>) {
        py.detach(|| self.inner.close())
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    fn __exit__(&self, py: Python<'_>, _a: Py<PyAny>, _b: Py<PyAny>, _c: Py<PyAny>) {
        self.close(py)
    }
}

#[pyclass(frozen)]
struct Sandbox(Arc<sandbox::Sandbox>);

#[pymethods]
impl Sandbox {
    #[pyo3(signature = (cmd, *, stdin=None, cwd=None, env=None, timeout=None, max_output=1 << 20))]
    #[allow(clippy::too_many_arguments)]
    fn step<'py>(
        &self, py: Python<'py>, cmd: String, stdin: Option<Vec<u8>>, cwd: Option<String>,
        env: Option<BTreeMap<String, String>>, timeout: Option<f64>, max_output: usize,
    ) -> PyResult<Bound<'py, PyAny>> {
        let timeout = timeout.map(Duration::try_from_secs_f64).transpose().map_err(|e| PyValueError::new_err(format!("timeout: {e}")))?;
        let step = sandbox::Step { cmd, stdin, cwd, env: env.unwrap_or_default(), timeout, max_output };
        let sb = self.0.clone();
        future_into_py(py, async move {
            let o = sb.step(step).await?;
            Python::attach(|py| {
                Ok(StepResult {
                    exit_code: o.exit_code,
                    timed_out: o.timed_out,
                    oom_killed: o.oom_killed,
                    truncated: o.truncated,
                    duration: o.duration.as_secs_f64(),
                    out: Py::new(py, Buffer(o.stdout))?,
                    err: Py::new(py, Buffer(o.stderr))?,
                })
            })
        })
    }

    #[pyo3(signature = (*, processes=true))]
    fn fork<'py>(&self, py: Python<'py>, processes: bool) -> PyResult<Bound<'py, PyAny>> {
        let sb = self.0.clone();
        future_into_py(py, async move { Ok(Sandbox(Arc::new(sb.fork(processes).await?))) })
    }

    fn reset<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let sb = self.0.clone();
        future_into_py(py, async move { Ok(sb.reset().await?) })
    }
}

#[pyclass(frozen, get_all)]
struct StepResult {
    exit_code: i32,
    timed_out: bool,
    oom_killed: bool,
    truncated: bool,
    duration: f64,
    #[pyo3(name = "_out")]
    out: Py<Buffer>,
    #[pyo3(name = "_err")]
    err: Py<Buffer>,
}

#[pymethods]
impl StepResult {
    #[getter]
    fn stdout<'py>(&self, py: Python<'py>) -> Bound<'py, PyString> {
        PyString::new(py, &String::from_utf8_lossy(&self.out.get().0))
    }

    #[getter]
    fn stderr<'py>(&self, py: Python<'py>) -> Bound<'py, PyString> {
        PyString::new(py, &String::from_utf8_lossy(&self.err.get().0))
    }

    #[getter]
    fn stdout_view<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyMemoryView>> {
        PyMemoryView::from(self.out.bind(py))
    }

    #[getter]
    fn stderr_view<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyMemoryView>> {
        PyMemoryView::from(self.err.bind(py))
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!("StepResult(exit_code={}, stdout={}, stderr={}, timed_out={}, oom_killed={})",
            self.exit_code, self.stdout(py).repr()?, self.stderr(py).repr()?,
            self.timed_out.into_py_any(py)?, self.oom_killed.into_py_any(py)?))
    }
}

#[pyclass(frozen)]
struct Buffer(Vec<u8>);

#[pymethods]
impl Buffer {
    unsafe fn __getbuffer__(slf: Bound<'_, Self>, view: *mut ffi::Py_buffer, flags: c_int) -> PyResult<()> {
        let data = &slf.get().0;
        match unsafe { ffi::PyBuffer_FillInfo(view, slf.as_ptr(), data.as_ptr() as *mut c_void, data.len() as isize, 1, flags) } {
            0 => Ok(()),
            _ => Err(PyErr::take(slf.py()).unwrap_or_else(|| PyBufferError::new_err("buffer unavailable"))),
        }
    }
}

#[pyfunction]
fn _close_all(py: Python<'_>) {
    let live = std::mem::take(&mut *LIVE.lock().unwrap());
    py.detach(|| live.iter().filter_map(Weak::upgrade).for_each(|o| o.close()))
}

#[pymodule]
fn _tinecell(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    let mut rt = tokio::runtime::Builder::new_multi_thread();
    rt.enable_all().max_blocking_threads(cores * 2);
    pyo3_async_runtimes::tokio::init(rt);

    m.add_class::<Orchestrator>()?;
    m.add_class::<Sandbox>()?;
    m.add_class::<StepResult>()?;
    let close_all = wrap_pyfunction!(_close_all, m)?;
    m.py().import("atexit")?.call_method1("register", (close_all,))?;
    Ok(())
}
