use std::io;

use io::BufWriter;
use io::Write;

use io::BufRead;

use zrip::FrameEncoder;

pub struct MagicNo(u32);

impl MagicNo {
    pub const BASE: Self = Self(0x184d_2a50);

    pub const SKIP0: Self = Self::BASE;

    pub const SKIP1: Self = Self(Self::BASE.0 + 0x01);
    pub const SKIP2: Self = Self(Self::BASE.0 + 0x02);
    pub const SKIP3: Self = Self(Self::BASE.0 + 0x03);
    pub const SKIP4: Self = Self(Self::BASE.0 + 0x04);
    pub const SKIP5: Self = Self(Self::BASE.0 + 0x05);
    pub const SKIP6: Self = Self(Self::BASE.0 + 0x06);
    pub const SKIP7: Self = Self(Self::BASE.0 + 0x07);
    pub const SKIP8: Self = Self(Self::BASE.0 + 0x08);
    pub const SKIP9: Self = Self(Self::BASE.0 + 0x09);
    pub const SKIPA: Self = Self(Self::BASE.0 + 0x0a);
    pub const SKIPB: Self = Self(Self::BASE.0 + 0x0b);
    pub const SKIPC: Self = Self(Self::BASE.0 + 0x0c);
    pub const SKIPD: Self = Self(Self::BASE.0 + 0x0d);
    pub const SKIPE: Self = Self(Self::BASE.0 + 0x0e);
    pub const SKIPF: Self = Self(Self::BASE.0 + 0x0f);

    pub const SEEKABLE_HDR: Self = Self::SKIPE;
    pub const SEEKABLE_FTR: Self = Self(0x8f92eab1);
}

impl MagicNo {
    pub const SKIP_LUT: Self = Self::SKIPC; // L(12): LUT
    pub const SKIP_MET: Self = Self::SKIPD; // M(13): Meta
}

impl MagicNo {
    pub fn to_writer<W>(&self, wtr: &mut W) -> Result<(), io::Error>
    where
        W: Write,
    {
        let le: [u8; 4] = self.0.to_le_bytes();
        wtr.write_all(&le)
    }
}

pub struct TinyLUT(pub Vec<f32>);

impl MagicNo {
    pub fn write_lut<W>(lut: &TinyLUT, wtr: &mut W) -> Result<(), io::Error>
    where
        W: Write,
    {
        Self::SKIP_LUT.to_writer(wtr)?;

        let fcnt: usize = lut.0.len();
        let fsiz: usize = fcnt << 2;
        let fsz: u32 = fsiz.try_into().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("too many floats({fcnt}): {e}"),
            )
        })?;
        let szle: [u8; 4] = fsz.to_le_bytes();
        wtr.write_all(&szle)?;

        for f in &lut.0 {
            let le: [u8; 4] = f.to_le_bytes();
            wtr.write_all(&le)?;
        }
        Ok(())
    }
}

pub struct SeekTable {
    pub compressed_size: u32,
    pub original_size: u32,
}

impl SeekTable {
    pub fn write_header<W>(wtr: &mut W, fcnt: u32) -> Result<(), io::Error>
    where
        W: Write,
    {
        MagicNo::SEEKABLE_HDR.to_writer(wtr)?;
        let ofsz: Option<u32> = (|| {
            let tabsz: u32 = 8;
            let tabtot: u32 = fcnt.checked_mul(tabsz)?;
            tabtot.checked_add(9)
        })();
        let fsz: u32 = ofsz.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("too many frames: {fcnt}"),
            )
        })?;

        let cle: [u8; 4] = fsz.to_le_bytes();
        wtr.write_all(&cle)?;
        Ok(())
    }
}

impl SeekTable {
    pub fn to_writer<W>(&self, wtr: &mut W) -> Result<(), io::Error>
    where
        W: Write,
    {
        wtr.write_all(&self.compressed_size.to_le_bytes())?;
        wtr.write_all(&self.original_size.to_le_bytes())?;
        Ok(())
    }
}

const FRAMES: u32 = 1;

impl SeekTable {
    pub fn write_footer<W>(wtr: &mut W) -> Result<(), io::Error>
    where
        W: Write,
    {
        let fle: [u8; 4] = FRAMES.to_le_bytes();
        wtr.write_all(&fle)?;
        wtr.write_all(&[0])?; // no checksum
        MagicNo::SEEKABLE_FTR.to_writer(wtr)?;
        Ok(())
    }
}

pub fn write_indices<W>(
    indices: &[u8],
    buf4z: &mut Vec<u8>,
    wtr: &mut W,
    level: i32,
) -> Result<(), io::Error>
where
    W: Write,
{
    let osz: u32 = indices.len().try_into().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("too many indices({}): {e}", indices.len()),
        )
    })?;

    buf4z.clear();
    let mut zwtr: FrameEncoder<_> = FrameEncoder::new(buf4z, level).map_err(io::Error::other)?;
    zwtr.write_all(indices)?;
    zwtr.flush()?;
    let buf4z: &mut Vec<u8> = zwtr.finish().map_err(io::Error::other)?;

    let csz: u32 = buf4z.len().try_into().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("too many bytes({}): {e}", buf4z.len()),
        )
    })?;

    wtr.write_all(buf4z)?;

    let stab = SeekTable {
        compressed_size: csz,
        original_size: osz,
    };

    SeekTable::write_header(wtr, FRAMES)?;
    stab.to_writer(wtr)?;
    SeekTable::write_footer(wtr)?;
    Ok(())
}

pub fn rdr2indices2zeek<R, W>(
    mut lmtd_indices: R,
    lut: &TinyLUT,
    buf4i: &mut Vec<u8>,
    buf4z: &mut Vec<u8>,
    mut wtr: W,
    level: i32,
) -> Result<(), io::Error>
where
    R: BufRead,
    W: Write,
{
    MagicNo::write_lut(lut, &mut wtr)?;
    buf4i.clear();
    lmtd_indices.read_to_end(buf4i)?;
    write_indices(buf4i, buf4z, &mut wtr, level)?;
    wtr.flush()
}

pub const INDICES_LIMIT_DEFAULT: u64 = 1048576;
pub const BUFCAP4INDICES_DEFAULT: usize = 1024;
pub const BUFCAP4ZSTD: usize = 1024;

pub struct SimpleConfig {
    pub indices_limit: u64,
    pub bufcap4indices: usize,
    pub bufcap4zstd: usize,
    pub level: i32,
}

impl Default for SimpleConfig {
    fn default() -> Self {
        Self {
            indices_limit: INDICES_LIMIT_DEFAULT,
            bufcap4indices: BUFCAP4INDICES_DEFAULT,
            bufcap4zstd: BUFCAP4ZSTD,
            level: zrip::DEFAULT_LEVEL,
        }
    }
}

impl SimpleConfig {
    pub fn rdr2indices2zeek<R, W>(&self, indices: R, lut: &TinyLUT, wtr: W) -> Result<(), io::Error>
    where
        R: BufRead,
        W: Write,
    {
        let lmtd = indices.take(self.indices_limit);
        let mut buf4i: Vec<u8> = Vec::with_capacity(self.bufcap4indices);
        let mut buf4z: Vec<u8> = Vec::with_capacity(self.bufcap4zstd);
        rdr2indices2zeek(lmtd, lut, &mut buf4i, &mut buf4z, wtr, self.level)
    }
}

impl SimpleConfig {
    pub fn stdin2indices2zeek2stdout(&self, lut: &TinyLUT) -> Result<(), io::Error> {
        let o = io::stdout();
        let mut ol = o.lock();
        self.rdr2indices2zeek(io::stdin().lock(), lut, BufWriter::new(&mut ol))?;
        ol.flush()
    }
}
