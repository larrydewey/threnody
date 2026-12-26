//! The camera, for video calls. GStreamer reads it and hands over two
//! streams of frames, on its own threads: 640×480 I420 for the call, and a
//! small mirrored RGBA preview for our own window. Nothing is kept: frames
//! go to the call and the screen, and the camera stops (light off) when
//! the [`Camera`] is dropped.

use gstreamer as gst;
use gstreamer::prelude::*;
use gstreamer_app as gst_app;

/// What the call is sent; WebRTC adapts it to the bandwidth.
pub const WIDTH: u32 = 640;
pub const HEIGHT: u32 = 480;
/// Our own picture, in the corner.
pub const PREVIEW_WIDTH: u32 = 320;
pub const PREVIEW_HEIGHT: u32 = 240;

pub struct Camera {
    pipeline: gst::Pipeline,
}

/// `(width, height, bytes)` of one frame.
type OnFrame = Box<dyn Fn(u32, u32, &[u8]) + Send + Sync>;

/// The cameras GStreamer can see (front and back, built-in and USB…).
fn cameras() -> Vec<gst::Device> {
    if gst::init().is_err() {
        return Vec::new();
    }
    let monitor = gst::DeviceMonitor::new();
    monitor.add_filter(Some("Video/Source"), None);
    if monitor.start().is_err() {
        return Vec::new();
    }
    let mut paths = Vec::new();
    let found = monitor
        .devices()
        .into_iter()
        // Infrared sensors (face unlock) offer only greyscale: not a camera
        // to call with. And one device can show up twice.
        .filter(|d| d.caps().is_some_and(|c| c.iter().any(|st| !greyscale(st))))
        .filter(|d| {
            let path = d.properties().and_then(|p| {
                p.get::<String>("api.v4l2.path")
                    .or_else(|_| p.get::<String>("device.path"))
                    .ok()
            });
            match path {
                Some(p) if paths.contains(&p) => false,
                Some(p) => {
                    paths.push(p);
                    true
                }
                None => true,
            }
        })
        .collect();
    monitor.stop();
    found
}

fn greyscale(st: &gst::StructureRef) -> bool {
    st.get::<&str>("format")
        .is_ok_and(|f| f.starts_with("GRAY"))
        || st
            .get::<&str>("drm-format")
            .is_ok_and(|f| f.trim_start().starts_with("R8") || f.trim_start().starts_with("R16"))
}

/// How many cameras there are to switch between.
pub fn count() -> usize {
    cameras().len()
}

/// A GStreamer source for camera number `which` (of [`count`]; the
/// default camera when there's no such one).
pub fn source(which: usize) -> Result<gst::Element, String> {
    match cameras().get(which) {
        Some(d) => d.create_element(None).map_err(|e| e.to_string()),
        None => gst::ElementFactory::make("v4l2src")
            .build()
            .map_err(|e| e.to_string()),
    }
}

/// How a camera takes its largest pictures: the caps to ask it for, and
/// whether they arrive as JPEG (webcams send large pictures only so).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StillMode {
    pub caps: gst::Caps,
    pub jpeg: bool,
}

/// The mode with the most pixels, at most `max_side` a side, that still
/// makes a usable preview (10 frames a second); `jpeg`: whether JPEG can
/// be decoded here. None leaves the choice to GStreamer.
fn still_mode(caps: &gst::Caps, max_side: i32, jpeg: bool) -> Option<StillMode> {
    let fast = |st: &gst::StructureRef| {
        let ok = |f: gst::Fraction| f.numer() >= 10 * f.denom();
        if let Ok(f) = st.get::<gst::Fraction>("framerate") {
            ok(f)
        } else if let Ok(l) = st.get::<gst::List>("framerate") {
            l.iter().any(|v| v.get::<gst::Fraction>().is_ok_and(ok))
        } else {
            true
        }
    };
    caps.iter()
        .filter_map(|st| {
            let is_jpeg = st.name() == "image/jpeg";
            let raw = st.name() == "video/x-raw" && st.has_field("format") && !greyscale(st);
            let (w, h) = (st.get::<i32>("width").ok()?, st.get::<i32>("height").ok()?);
            let usable = (raw || (is_jpeg && jpeg)) && w.max(h) <= max_side && fast(st);
            // As large either way: uncompressed is the better picture.
            usable.then_some((i64::from(w) * i64::from(h), !is_jpeg, w, h))
        })
        .max()
        .map(|(_, raw, w, h)| StillMode {
            caps: gst::Caps::builder(if raw { "video/x-raw" } else { "image/jpeg" })
                .field("width", w)
                .field("height", h)
                .build(),
            jpeg: !raw,
        })
}

/// A source for camera number `which` as [`source`] gives, and how to
/// take photos with it.
pub fn still_source(
    which: usize,
    max_side: i32,
) -> Result<(gst::Element, Option<StillMode>), String> {
    gst::init().map_err(|e| e.to_string())?;
    let jpeg = gst::ElementFactory::find("jpegdec").is_some();
    let mode = cameras()
        .get(which)
        .and_then(|d| d.caps())
        .and_then(|c| still_mode(&c, max_side, jpeg));
    Ok((source(which)?, mode))
}

impl Camera {
    /// Starts camera number `which` (of [`count`]; the default camera
    /// when there's no such one). `send` gets I420 frames for the call,
    /// `preview` RGBA ones (mirrored, as people expect to see themselves).
    pub fn start(which: usize, send: OnFrame, preview: OnFrame) -> Result<Self, String> {
        gst::init().map_err(|e| e.to_string())?;
        let desc = format!(
            "videoconvert name=head ! videoscale ! videorate \
             ! video/x-raw,width={WIDTH},height={HEIGHT},framerate=30/1 ! tee name=t \
             t. ! queue leaky=downstream max-size-buffers=1 ! videoconvert \
               ! video/x-raw,format=I420 ! appsink name=send sync=false max-buffers=1 drop=true \
             t. ! queue leaky=downstream max-size-buffers=1 ! videoflip method=horizontal-flip \
               ! videoscale ! videoconvert \
               ! video/x-raw,format=RGBA,width={PREVIEW_WIDTH},height={PREVIEW_HEIGHT} \
               ! appsink name=preview sync=false max-buffers=1 drop=true"
        );
        let pipeline = gst::parse::launch(&desc)
            .map_err(|e| e.to_string())?
            .downcast::<gst::Pipeline>()
            .map_err(|_| "not a pipeline".to_owned())?;
        let source = source(which)?;
        let head = pipeline.by_name("head").ok_or("no head")?;
        pipeline.add(&source).map_err(|e| e.to_string())?;
        source.link(&head).map_err(|e| e.to_string())?;
        for (name, deliver) in [("send", send), ("preview", preview)] {
            let sink = pipeline
                .by_name(name)
                .and_then(|e| e.downcast::<gst_app::AppSink>().ok())
                .ok_or("no appsink")?;
            sink.set_callbacks(
                gst_app::AppSinkCallbacks::builder()
                    .new_sample(move |s| {
                        let sample = s.pull_sample().map_err(|_| gst::FlowError::Eos)?;
                        let size = sample.caps().and_then(|c| c.structure(0)).and_then(|st| {
                            Some((st.get::<i32>("width").ok()?, st.get::<i32>("height").ok()?))
                        });
                        if let (Some(buf), Some((w, h))) = (sample.buffer(), size)
                            && let Ok(map) = buf.map_readable()
                        {
                            deliver(w as u32, h as u32, map.as_slice());
                        }
                        Ok(gst::FlowSuccess::Ok)
                    })
                    .build(),
            );
        }
        pipeline
            .set_state(gst::State::Playing)
            .map_err(|_| "the camera didn't start (is another app using it?)".to_owned())?;
        Ok(Self { pipeline })
    }
}

impl Drop for Camera {
    fn drop(&mut self) {
        let _ = self.pipeline.set_state(gst::State::Null);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn photos_use_the_largest_mode_that_keeps_up() {
        gst::init().unwrap();
        let mode = |caps: &str, jpeg| {
            use std::str::FromStr;
            still_mode(&gst::Caps::from_str(caps).unwrap(), 4096, jpeg)
        };
        let size = |m: Option<StillMode>| {
            m.map(|m| {
                let s = m.caps.structure(0).unwrap().to_owned();
                (
                    s.get::<i32>("width").unwrap(),
                    s.get::<i32>("height").unwrap(),
                    m.jpeg,
                )
            })
        };
        let webcam = "image/jpeg,width=2592,height=1944,framerate=30/1; \
                      image/jpeg,width=1280,height=720,framerate=30/1; \
                      video/x-raw,format=YUY2,width=2592,height=1944,framerate=2/1; \
                      video/x-raw,format=YUY2,width=640,height=480,framerate={30/1,15/1}";
        assert_eq!(size(mode(webcam, true)), Some((2592, 1944, true)));
        assert_eq!(size(mode(webcam, false)), Some((640, 480, false)));
        // An infrared sensor, or one too large: left to GStreamer.
        assert_eq!(
            mode("video/x-raw,format=GRAY8,width=640,height=360", true),
            None
        );
        assert_eq!(mode("image/jpeg,width=8000,height=6000", true), None);
    }

    /// Opens this machine's camera for two seconds and counts the frames;
    /// none are kept. Run by hand: `cargo test -p threnody-desktop --
    /// --ignored camera`.
    #[test]
    #[ignore = "needs a camera"]
    fn camera_delivers_both_streams() {
        let (sent, shown) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (s, p) = (sent.clone(), shown.clone());
        eprintln!("{} camera(s)", count());
        let cam = Camera::start(
            0,
            Box::new(move |w, h, i420| {
                assert_eq!((w, h), (WIDTH, HEIGHT));
                assert!(i420.len() >= (w * h * 3 / 2) as usize);
                s.fetch_add(1, Ordering::Relaxed);
            }),
            Box::new(move |w, h, rgba| {
                assert_eq!((w, h), (PREVIEW_WIDTH, PREVIEW_HEIGHT));
                assert_eq!(rgba.len(), (w * h * 4) as usize);
                p.fetch_add(1, Ordering::Relaxed);
            }),
        )
        .expect("camera");
        std::thread::sleep(std::time::Duration::from_secs(2));
        drop(cam);
        let (sent, shown) = (sent.load(Ordering::Relaxed), shown.load(Ordering::Relaxed));
        eprintln!("{sent} frames for the call, {shown} previews in 2 s");
        assert!(sent >= 20 && shown >= 20);
    }
}
