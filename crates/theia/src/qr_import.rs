//! Offline scanner for a single QR in PNG or Theia's exact exported SVG.
//! No generic SVG/XML interpreter, URL fetching, external program or telemetry.
use std::path::Path;
use theia_client::qr_image::{self, Format, MAX_IMAGE_BYTES};
use zeroize::Zeroizing;

const INVALID: &str = "Не удалось прочитать один QR с приглашением Theia.";

pub(crate) fn image_path(raw: &str) -> bool {
    !raw.starts_with("theia://")
        && Path::new(raw)
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("png") || s.eq_ignore_ascii_case("svg"))
}

pub(crate) fn scan_file(raw: &str) -> Result<Zeroizing<String>, &'static str> {
    if !image_path(raw) {
        return Err(INVALID);
    }
    // A QR may contain a live credential. Explicit absolute local, regular,
    // non-symlink file; require the same private-file contract as credentials.
    let path = Path::new(raw);
    let data = crate::bounded_input::read(path, MAX_IMAGE_BYTES, true, true)
        .map_err(|_| "QR-файл должен быть локальным, абсолютным и защищённым.")?;
    if path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("png"))
    {
        scan_bytes(&data, Format::Png)
    } else {
        scan_bytes(&data, Format::Svg)
    }
}

fn scan_bytes(data: &[u8], format: Format) -> Result<Zeroizing<String>, &'static str> {
    let text = qr_image::decode_image(data, format, crate::invite::MAX_URI)?;
    crate::invite::decode_wire(&text).map_err(|_| INVALID)?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_local_image_paths_are_accepted() {
        assert!(image_path("image.PNG"));
        assert!(image_path("image.svg"));
        assert!(!image_path("image.jpg"));
        assert!(!image_path("theia://image.svg"));
        assert!(scan_file("relative.svg").is_err());
        assert!(scan_file("image.jpg").is_err());
    }

    #[test]
    fn decodes_actual_png_qr_matrix_and_rejects_noninvitation() {
        let crate::config::Config::Client(doc) =
            crate::config::parse(include_str!("../../../examples/client.toml")).unwrap()
        else {
            panic!("client")
        };
        let link = crate::invite::Invitation::public_from_profile(&doc.client.profiles[0])
            .unwrap()
            .encode()
            .unwrap();
        assert_eq!(
            scan_bytes(&png_qr(&link), Format::Png).unwrap().as_str(),
            link.as_str()
        );
        assert!(scan_bytes(&png_qr("not an invitation"), Format::Png).is_err());
    }

    fn png_qr(text: &str) -> Vec<u8> {
        let qr = qrcode::QrCode::new(text.as_bytes()).unwrap();
        let width = (qr.width() + 8) * 4;
        let mut pixels = vec![255u8; width * width];
        for y in 0..qr.width() {
            for x in 0..qr.width() {
                if qr[(x, y)] == qrcode::Color::Dark {
                    for dy in 0..4 {
                        let i = ((y + 4) * 4 + dy) * width + (x + 4) * 4;
                        pixels[i..i + 4].fill(0);
                    }
                }
            }
        }
        let mut png = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut png, width as u32, width as u32);
            encoder.set_color(png::ColorType::Grayscale);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().unwrap();
            writer.write_image_data(&pixels).unwrap();
        }
        png
    }
}
