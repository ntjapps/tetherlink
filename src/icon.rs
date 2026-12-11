//! The program icon, drawn in code so no image file has to be decoded at run
//! time: a rounded square holding a ring with a dot (a hotspot symbol). The
//! colour tells the state, grey while stopped and green while running.

/// Samples per pixel side for smooth edges.
const SAMPLES: u32 = 4;
const WHITE: [f32; 3] = [255.0, 255.0, 255.0];
const IDLE: [f32; 3] = [71.0, 85.0, 105.0];
const ACTIVE: [f32; 3] = [22.0, 163.0, 74.0];

/// `size` x `size` RGBA pixels (not premultiplied), row by row from the top.
pub fn rgba(size: u32, active: bool) -> Vec<u8> {
    let background = if active { ACTIVE } else { IDLE };
    let side = size as f32;
    let total = (SAMPLES * SAMPLES) as f32;
    let mut pixels = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let (mut inside, mut glyph) = (0.0, 0.0);
            for sy in 0..SAMPLES {
                for sx in 0..SAMPLES {
                    let px = (x as f32 + (sx as f32 + 0.5) / SAMPLES as f32) / side;
                    let py = (y as f32 + (sy as f32 + 0.5) / SAMPLES as f32) / side;
                    if in_square(px, py) {
                        inside += 1.0;
                        if in_glyph(px, py) {
                            glyph += 1.0;
                        }
                    }
                }
            }
            let white = if inside > 0.0 { glyph / inside } else { 0.0 };
            for (base, top) in background.iter().zip(WHITE) {
                pixels.push((base * (1.0 - white) + top * white).round() as u8);
            }
            pixels.push((inside / total * 255.0).round() as u8);
        }
    }
    pixels
}

/// Inside the rounded square that fills the unit square.
fn in_square(x: f32, y: f32) -> bool {
    const RADIUS: f32 = 0.22;
    let qx = (x - 0.5).abs() - (0.5 - RADIUS);
    let qy = (y - 0.5).abs() - (0.5 - RADIUS);
    let outside = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    outside + qx.max(qy).min(0.0) <= RADIUS
}

/// Inside the ring or the dot at the centre.
fn in_glyph(x: f32, y: f32) -> bool {
    let distance = ((x - 0.5).powi(2) + (y - 0.5).powi(2)).sqrt();
    distance <= 0.11 || (0.27..=0.35).contains(&distance)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel(pixels: &[u8], size: u32, x: u32, y: u32) -> [u8; 4] {
        let at = ((y * size + x) * 4) as usize;
        [pixels[at], pixels[at + 1], pixels[at + 2], pixels[at + 3]]
    }

    #[test]
    fn has_four_bytes_per_pixel() {
        assert_eq!(rgba(32, false).len(), 32 * 32 * 4);
        assert!(rgba(0, false).is_empty());
    }

    #[test]
    fn corners_are_transparent_and_the_centre_is_white() {
        let size = 64;
        let icon = rgba(size, false);
        assert_eq!(pixel(&icon, size, 0, 0)[3], 0);
        assert_eq!(pixel(&icon, size, size - 1, size - 1)[3], 0);
        assert_eq!(pixel(&icon, size, size / 2, size / 2), [255, 255, 255, 255]);
    }

    #[test]
    fn the_background_colour_follows_the_state() {
        let size = 64;
        // Inside the square, between the dot and the ring.
        let (x, y) = (size / 2 + 12, size / 2);
        assert_eq!(pixel(&rgba(size, false), size, x, y), [71, 85, 105, 255]);
        assert_eq!(pixel(&rgba(size, true), size, x, y), [22, 163, 74, 255]);
    }
}
