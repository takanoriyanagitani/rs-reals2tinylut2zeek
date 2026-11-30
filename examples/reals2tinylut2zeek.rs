use std::io;
use std::process::ExitCode;

use rs_reals2tinylut2zeek::SimpleConfig;
use rs_reals2tinylut2zeek::TinyLUT;

fn io_envkey2val(key: &'static str) -> impl FnOnce() -> Result<String, io::Error> {
    move || std::env::var(key).or_else(|_| Ok(String::default()))
}

fn str2real(s: &str) -> Result<f32, io::Error> {
    str::parse(s).map_err(io::Error::other)
}

fn string2splited2reals(sep: char) -> impl Fn(String) -> Result<Vec<f32>, io::Error> {
    move |s: String| {
        let splited = s.split(sep);
        let mapd = splited.map(str2real);
        mapd.collect()
    }
}

pub const SEP_DEFAULT: char = ',';

fn string2char(s: String) -> Result<char, io::Error> {
    let mut chars = s.chars();
    let oc: Option<char> = chars.next();
    oc.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("no char got: {s}")))
}

fn io_bind<F, G, T, U, E>(impure: F, pure: G) -> impl FnOnce() -> Result<U, E>
where
    F: FnOnce() -> Result<T, E>,
    G: Fn(T) -> Result<U, E>,
{
    move || {
        let t: T = impure()?;
        pure(t)
    }
}

fn io_sep() -> impl FnOnce() -> Result<char, io::Error> {
    io_bind(io_envkey2val("ENV_LUT_SEP"), string2char)
}

fn io_sep_default() -> impl FnOnce() -> char {
    || io_sep()().unwrap_or(SEP_DEFAULT)
}

fn io_reals() -> impl FnOnce() -> Result<Vec<f32>, io::Error> {
    io_bind(
        io_envkey2val("ENV_LUT_REALS"),
        string2splited2reals(io_sep_default()()),
    )
}

fn io_cfg() -> impl FnOnce() -> Result<SimpleConfig, io::Error> {
    move || Ok(SimpleConfig::default())
}

fn io_main() -> impl FnOnce() -> Result<(), io::Error> {
    || {
        let cfg: SimpleConfig = io_cfg()()?;
        let reals: Vec<f32> = io_reals()()?;
        let lut = TinyLUT(reals);
        cfg.stdin2indices2zeek2stdout(&lut)
    }
}

fn sub() -> Result<(), io::Error> {
    io_main()()
}

fn main() -> ExitCode {
    sub().map(|_| ExitCode::SUCCESS).unwrap_or_else(|e| {
        eprintln!("{e}");
        ExitCode::FAILURE
    })
}
