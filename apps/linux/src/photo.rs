//! Taking a photo with the camera, for a chat: a live preview, then the
//! photo to use or take again. Frames stay in memory; the photo used is
//! written without metadata as a draft (like an edited photo's), sealed
//! with the chat's photos once sent. The camera stops (light off) when a
//! photo is taken and when the dialog closes. Scroll, pinch or + and - zoom,
//! by cropping: webcams seldom have a lens that does it.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};

use adw::prelude::*;
use gstreamer as gst;
use gstreamer::prelude::*;
use gstreamer_app as gst_app;
use gtk::{gdk, glib};

use crate::camera::{self, StillMode};
use crate::ui;
use crate::viewer::MAX_SIDE;
use crate::window::App;

const PREVIEW_WIDTH: i32 = 640;
/// Cropping closer than this leaves too few pixels.
const MAX_ZOOM: f64 = 4.0;

/// Pixels to cut from each side of `len` to show its middle `zoom` times
/// larger: even, as subsampled colour needs.
fn cut(len: i32, zoom: f64) -> i32 {
    #[allow(clippy::cast_possible_truncation)]
    let c = (f64::from(len) * (1.0 - 1.0 / zoom.max(1.0)) / 2.0) as i32;
    c & !1
}

/// RGB rows without padding.
struct Still {
    rgb: Vec<u8>,
    width: i32,
    height: i32,
}

type OnPreview = Box<dyn Fn(i32, i32, &[u8]) + Send + Sync>;
type OnFailed = Box<dyn Fn(String) + Send + Sync>;

/// A camera ready to take a photo.
struct Shooter {
    pipeline: gst::Pipeline,
    still: gst_app::AppSink,
    /// Crops, to zoom; None without the element (the good plugins).
    crop: Option<gst::Element>,
}

/// Rows of `row` bytes from ones padded to a multiple of 4.
fn unpad(data: &[u8], row: usize, rows: usize) -> Option<Vec<u8>> {
    let stride = row.checked_add(3)? & !3;
    let mut out = Vec::with_capacity(row * rows);
    for y in 0..rows {
        out.extend_from_slice(data.get(y * stride..y * stride + row)?);
    }
    Some(out)
}

fn size_of(sample: &gst::Sample) -> Option<(i32, i32)> {
    let s = sample.caps()?.structure(0)?;
    let (w, h) = (s.get::<i32>("width").ok()?, s.get::<i32>("height").ok()?);
    (w > 0 && h > 0).then_some((w, h))
}

impl Shooter {
    /// Starts `source` in `mode`. `preview` gets mirrored RGBA frames (as
    /// people expect to see themselves), `failed` the first error.
    fn start(
        source: &gst::Element,
        mode: Option<&StillMode>,
        preview: OnPreview,
        failed: OnFailed,
    ) -> Result<Self, String> {
        gst::init().map_err(|e| e.to_string())?;
        // 15 frames a second are enough to aim with, and spare the CPU
        // the camera's full size at 30.
        let decode = if mode.is_some_and(|m| m.jpeg) {
            "! jpegdec "
        } else {
            ""
        };
        let crop = if gst::ElementFactory::find("videocrop").is_some() {
            "! videocrop name=crop "
        } else {
            ""
        };
        let desc = format!(
            "capsfilter name=head ! videorate drop-only=true max-rate=15 {decode}! videoconvert {crop}! tee name=t \
             t. ! queue leaky=downstream max-size-buffers=1 ! videoconvert \
                ! video/x-raw,format=RGB ! appsink name=still sync=false max-buffers=1 drop=true \
             t. ! queue leaky=downstream max-size-buffers=1 ! videoscale ! videoflip method=horizontal-flip \
                ! videoconvert ! video/x-raw,format=RGBA,width={PREVIEW_WIDTH},pixel-aspect-ratio=1/1 \
                ! appsink name=preview sync=false max-buffers=1 drop=true"
        );
        let pipeline = gst::parse::launch(&desc)
            .map_err(|e| e.to_string())?
            .downcast::<gst::Pipeline>()
            .map_err(|_| "not a pipeline".to_owned())?;
        let head = pipeline.by_name("head").ok_or("no head")?;
        if let Some(m) = mode {
            head.set_property("caps", &m.caps);
        }
        pipeline.add(source).map_err(|e| e.to_string())?;
        source.link(&head).map_err(|e| e.to_string())?;
        let sink = |name: &str| {
            pipeline
                .by_name(name)
                .and_then(|e| e.downcast::<gst_app::AppSink>().ok())
                .ok_or("no appsink")
        };
        sink("preview")?.set_callbacks(
            gst_app::AppSinkCallbacks::builder()
                .new_sample(move |s| {
                    let sample = s.pull_sample().map_err(|_| gst::FlowError::Eos)?;
                    if let (Some((w, h)), Some(buf)) = (size_of(&sample), sample.buffer())
                        && let Ok(map) = buf.map_readable()
                    {
                        preview(w, h, map.as_slice());
                    }
                    Ok(gst::FlowSuccess::Ok)
                })
                .build(),
        );
        let still = sink("still")?;
        let bus = pipeline.bus().ok_or("no bus")?;
        let reported = AtomicBool::new(false);
        bus.set_sync_handler(move |_, msg| {
            if let gst::MessageView::Error(e) = msg.view()
                && !reported.swap(true, Ordering::Relaxed)
            {
                failed(e.error().to_string());
            }
            gst::BusSyncReply::Drop
        });
        let crop = pipeline.by_name("crop");
        let this = Self {
            pipeline,
            still,
            crop,
        };
        this.pipeline
            .set_state(gst::State::Playing)
            .map_err(|_| "the camera didn't start (is another app using it?)".to_owned())?;
        Ok(this)
    }

    /// Shows, and takes, only the middle of the picture, `zoom` times larger.
    fn zoom(&self, zoom: f64) {
        let Some(crop) = &self.crop else { return };
        let Some((w, h)) = crop
            .static_pad("sink")
            .and_then(|p| p.current_caps())
            .and_then(|c| {
                let s = c.structure(0)?;
                Some((s.get::<i32>("width").ok()?, s.get::<i32>("height").ok()?))
            })
        else {
            return;
        };
        for (side, n) in [
            ("left", cut(w, zoom)),
            ("right", cut(w, zoom)),
            ("top", cut(h, zoom)),
            ("bottom", cut(h, zoom)),
        ] {
            crop.set_property(side, n);
        }
    }

    /// The camera's next frame, at full size. Blocking, briefly.
    fn shoot(&self) -> Result<Still, String> {
        // The one waiting may be from before the button was pressed.
        let _ = self.still.try_pull_sample(gst::ClockTime::ZERO);
        let sample = self
            .still
            .try_pull_sample(gst::ClockTime::from_seconds(3))
            .ok_or("the camera gave no picture")?;
        let (width, height) = size_of(&sample).ok_or("the camera gave no picture")?;
        let map = sample
            .buffer()
            .and_then(|b| b.map_readable().ok())
            .ok_or("the camera gave no picture")?;
        let rgb = unpad(&map, width as usize * 3, height as usize)
            .ok_or("the camera's picture was cut short")?;
        Ok(Still { rgb, width, height })
    }
}

impl Drop for Shooter {
    fn drop(&mut self) {
        let _ = self.pipeline.set_state(gst::State::Null);
    }
}

enum Seen {
    Frame(i32, i32, Vec<u8>),
    Failed(String),
}

struct PhotoDialog {
    app: std::rc::Weak<App>,
    persona: Option<String>,
    dialog: glib::WeakRef<adw::Dialog>,
    picture: gtk::Picture,
    status: adw::StatusPage,
    shoot: gtk::Button,
    again: gtk::Button,
    keep: gtk::Button,
    switch: gtk::Button,
    shooter: RefCell<Option<Shooter>>,
    taken: RefCell<Option<Still>>,
    which: Cell<usize>,
    zoom: Cell<f64>,
    zoomed: gtk::Label,
    cameras: Cell<usize>,
    /// Bumped by each camera start and stop: what an older one still
    /// brings is dropped.
    run: Cell<u64>,
    closed: Cell<bool>,
    done: Box<dyn Fn(PathBuf)>,
}

/// Opens the camera; `done` gets the photo used, as a draft of the
/// identity's (`Core::edit_draft_path`).
pub fn open(app: &Rc<App>, persona: Option<String>, done: impl Fn(PathBuf) + 'static) {
    let dialog = adw::Dialog::builder()
        .title("Take a photo")
        .content_width(720)
        .content_height(640)
        .build();
    let header = adw::HeaderBar::new();
    let switch = gtk::Button::from_icon_name("camera-switch-symbolic");
    switch.set_tooltip_text(Some("Switch camera"));
    switch.set_visible(false);
    header.pack_end(&switch);
    let picture = gtk::Picture::builder()
        .can_shrink(true)
        .content_fit(gtk::ContentFit::Contain)
        .hexpand(true)
        .vexpand(true)
        .build();
    let status = adw::StatusPage::builder()
        .icon_name("camera-photo-symbolic")
        .title("Starting the camera…")
        .build();
    let overlay = gtk::Overlay::new();
    overlay.add_css_class("scan-preview");
    overlay.set_child(Some(&picture));
    overlay.add_overlay(&status);
    let zoomed = ui::label("", &["osd", "zoom-level"]);
    zoomed.set_halign(gtk::Align::Center);
    zoomed.set_valign(gtk::Align::End);
    zoomed.set_margin_bottom(12);
    zoomed.set_visible(false);
    overlay.add_overlay(&zoomed);
    let button = |text: &str, main: bool| {
        let b = gtk::Button::with_label(text);
        b.add_css_class("pill");
        if main {
            b.add_css_class("suggested-action");
        }
        b.set_visible(false);
        b
    };
    let shoot = button("Take photo", true);
    let again = button("Take it again", false);
    let keep = button("Use photo", true);
    let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    buttons.set_halign(gtk::Align::Center);
    buttons.set_margin_top(12);
    buttons.set_margin_bottom(12);
    for b in [&shoot, &again, &keep] {
        buttons.append(b);
    }
    let column = gtk::Box::new(gtk::Orientation::Vertical, 0);
    column.append(&overlay);
    column.append(&buttons);
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(&column));
    dialog.set_child(Some(&view));

    let this = Rc::new(PhotoDialog {
        app: Rc::downgrade(app),
        persona,
        dialog: dialog.downgrade(),
        picture,
        status,
        shoot,
        again,
        keep,
        switch,
        shooter: RefCell::default(),
        taken: RefCell::default(),
        which: Cell::new(0),
        zoom: Cell::new(1.0),
        zoomed,
        cameras: Cell::new(1),
        run: Cell::new(0),
        closed: Cell::new(false),
        done: Box::new(done),
    });
    type Act = fn(&Rc<PhotoDialog>);
    let acts: [(&gtk::Button, Act); 4] = [
        (&this.shoot, PhotoDialog::take),
        (&this.again, PhotoDialog::start),
        (&this.keep, PhotoDialog::keep),
        (&this.switch, |t| {
            t.which.set((t.which.get() + 1) % t.cameras.get().max(1));
            t.start();
        }),
    ];
    for (b, act) in acts {
        let weak = Rc::downgrade(&this);
        b.connect_clicked(move |_| {
            if let Some(t) = weak.upgrade() {
                act(&t);
            }
        });
    }
    let scroll = gtk::EventControllerScroll::new(gtk::EventControllerScrollFlags::VERTICAL);
    let weak = Rc::downgrade(&this);
    scroll.connect_scroll(move |_, _, dy| {
        if let Some(t) = weak.upgrade() {
            t.zoom_to(t.zoom.get() * if dy < 0.0 { 1.1 } else { 1.0 / 1.1 });
        }
        glib::Propagation::Stop
    });
    overlay.add_controller(scroll);
    let pinch = gtk::GestureZoom::new();
    let from = Rc::new(Cell::new(1.0));
    let (weak, f) = (Rc::downgrade(&this), from.clone());
    pinch.connect_begin(move |_, _| {
        if let Some(t) = weak.upgrade() {
            f.set(t.zoom.get());
        }
    });
    let weak = Rc::downgrade(&this);
    pinch.connect_scale_changed(move |_, scale| {
        if let Some(t) = weak.upgrade() {
            t.zoom_to(from.get() * scale);
        }
    });
    overlay.add_controller(pinch);
    let keys = gtk::EventControllerKey::new();
    let weak = Rc::downgrade(&this);
    keys.connect_key_pressed(move |_, key, _, _| {
        use gdk::Key;
        let Some(t) = weak.upgrade() else {
            return glib::Propagation::Proceed;
        };
        match key {
            Key::plus | Key::KP_Add | Key::equal => t.zoom_to(t.zoom.get() * 1.25),
            Key::minus | Key::KP_Subtract => t.zoom_to(t.zoom.get() / 1.25),
            Key::_0 | Key::KP_0 => t.zoom_to(1.0),
            _ => return glib::Propagation::Proceed,
        }
        glib::Propagation::Stop
    });
    dialog.add_controller(keys);
    // The dialog keeps this alive. However it closes, the camera goes off.
    let t = this.clone();
    dialog.connect_closed(move |_| {
        t.closed.set(true);
        t.stop();
        t.taken.take();
    });
    dialog.present(Some(&app.window));
    this.start();
    let weak = Rc::downgrade(&this);
    ui::bg(camera::count, move |n| {
        if let Some(t) = weak.upgrade() {
            t.cameras.set(n);
            t.switch.set_visible(n > 1 && t.taken.borrow().is_none());
        }
    });
}

impl PhotoDialog {
    /// Stops the camera, off the main thread (closing it can take a moment).
    fn stop(&self) {
        self.run.set(self.run.get() + 1);
        if let Some(s) = self.shooter.take() {
            ui::bg_quiet(move || drop(s));
        }
    }

    fn zoom_to(&self, to: f64) {
        let shooter = self.shooter.borrow();
        let Some(s) = shooter.as_ref().filter(|s| s.crop.is_some()) else {
            return;
        };
        // Back to exactly 1, not nearly.
        let to = if to < 1.05 { 1.0 } else { to.min(MAX_ZOOM) };
        self.zoom.set(to);
        s.zoom(to);
        self.zoomed.set_text(&format!("{to:.1}×"));
        self.zoomed.set_visible(to > 1.0);
    }

    fn fail(&self, why: &str) {
        self.stop();
        self.zoomed.set_visible(false);
        self.shoot.set_visible(false);
        self.picture.set_paintable(gdk::Paintable::NONE);
        self.status.set_title("No camera");
        self.status.set_description(Some(why));
        self.status.set_visible(true);
    }

    fn start(self: &Rc<Self>) {
        self.stop();
        self.taken.take();
        self.zoom.set(1.0);
        self.zoomed.set_visible(false);
        self.again.set_visible(false);
        self.keep.set_visible(false);
        self.shoot.set_visible(false);
        self.switch.set_visible(self.cameras.get() > 1);
        self.picture.set_paintable(gdk::Paintable::NONE);
        self.status.set_title("Starting the camera…");
        self.status.set_description(None);
        self.status.set_visible(true);
        let run = self.run.get();
        let which = self.which.get();
        let (tx, rx) = async_channel::bounded::<Seen>(1);
        let errors = tx.clone();
        let weak = Rc::downgrade(self);
        ui::bg(
            move || {
                let (source, mode) = camera::still_source(which, MAX_SIDE)?;
                Shooter::start(
                    &source,
                    mode.as_ref(),
                    Box::new(move |w, h, px| {
                        let _ = tx.try_send(Seen::Frame(w, h, px.to_vec()));
                    }),
                    Box::new(move |e| {
                        let _ = errors.send_blocking(Seen::Failed(e));
                    }),
                )
            },
            move |r| {
                let current = weak
                    .upgrade()
                    .filter(|t| t.run.get() == run && !t.closed.get());
                match (current, r) {
                    (Some(t), Ok(s)) => {
                        t.shooter.replace(Some(s));
                    }
                    (Some(t), Err(e)) => t.fail(&e),
                    (None, Ok(s)) => ui::bg_quiet(move || drop(s)),
                    (None, Err(_)) => {}
                }
            },
        );
        let weak = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            while let Ok(seen) = rx.recv().await {
                let Some(t) = weak.upgrade() else { return };
                if t.run.get() != run || t.closed.get() {
                    return;
                }
                match seen {
                    Seen::Frame(w, h, px) => {
                        t.picture.set_paintable(Some(&gdk::MemoryTexture::new(
                            w,
                            h,
                            gdk::MemoryFormat::R8g8b8a8,
                            &glib::Bytes::from_owned(px),
                            w as usize * 4,
                        )));
                        if t.shooter.borrow().is_some() && !t.shoot.is_visible() {
                            t.status.set_visible(false);
                            t.shoot.set_sensitive(true);
                            t.shoot.set_visible(true);
                            t.shoot.grab_focus();
                        }
                    }
                    Seen::Failed(e) => return t.fail(&e),
                }
            }
        });
    }

    /// *Take photo*: the camera's next frame, then the camera goes off.
    fn take(self: &Rc<Self>) {
        let Some(s) = self.shooter.take() else { return };
        self.shoot.set_sensitive(false);
        self.switch.set_visible(false);
        let run = self.run.get() + 1;
        self.run.set(run);
        let weak = Rc::downgrade(self);
        ui::bg(
            move || s.shoot(),
            move |r| {
                let Some(t) = weak.upgrade() else { return };
                if t.run.get() != run || t.closed.get() {
                    return;
                }
                match r {
                    Ok(still) => {
                        t.picture.set_paintable(Some(&gdk::MemoryTexture::new(
                            still.width,
                            still.height,
                            gdk::MemoryFormat::R8g8b8,
                            &glib::Bytes::from(&still.rgb),
                            still.width as usize * 3,
                        )));
                        t.taken.replace(Some(still));
                        t.zoomed.set_visible(false);
                        t.shoot.set_visible(false);
                        t.again.set_visible(true);
                        t.keep.set_visible(true);
                        t.keep.grab_focus();
                    }
                    Err(e) => t.fail(&e),
                }
            },
        );
    }

    /// *Use photo*: written as a draft, for the send dialog.
    fn keep(self: &Rc<Self>) {
        let (Some(app), Some(still)) = (self.app.upgrade(), self.taken.take()) else {
            return;
        };
        let path = match app
            .core
            .edit_draft_path(self.persona.as_deref(), "photo.jpg")
        {
            Ok(p) => p,
            Err(e) => return self.fail(&format!("Couldn't keep the photo: {e}")),
        };
        self.keep.set_sensitive(false);
        let (this, p) = (self.clone(), path.clone());
        ui::bg(
            move || crate::editor::write_jpeg(&p, still.rgb, still.width, still.height),
            move |r| {
                // Closed meanwhile: not wanted any more.
                if this.closed.get() || r.is_err() {
                    let _ = std::fs::remove_file(&path);
                }
                match r {
                    _ if this.closed.get() => {}
                    Ok(()) => {
                        if let Some(d) = this.dialog.upgrade() {
                            d.close();
                        }
                        (this.done)(path);
                    }
                    Err(e) => {
                        this.keep.set_sensitive(true);
                        this.fail(&format!("Couldn't keep the photo: {e}"));
                    }
                }
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zooming_cuts_evenly() {
        assert_eq!(cut(1000, 1.0), 0);
        assert_eq!(cut(1000, 0.5), 0);
        assert_eq!(cut(1000, 2.0), 250);
        assert_eq!(cut(1282, 2.0), 320);
    }

    #[test]
    fn rows_lose_their_padding() {
        // 3 bytes a row, padded to 4.
        assert_eq!(
            unpad(&[1, 2, 3, 0, 4, 5, 6, 0], 3, 2),
            Some(vec![1, 2, 3, 4, 5, 6])
        );
        assert_eq!(unpad(&[1, 2, 3, 4], 4, 1), Some(vec![1, 2, 3, 4]));
        assert_eq!(unpad(&[1, 2, 3], 3, 2), None);
    }

    /// A made-up camera sending JPEG, as webcams do: the photo has the
    /// camera's full size, the preview is small.
    #[test]
    fn takes_a_photo_at_full_size() {
        let needed = [
            "videotestsrc",
            "jpegenc",
            "jpegdec",
            "videorate",
            "videoconvert",
            "videoscale",
            "videoflip",
            "appsink",
        ];
        if gst::init().is_err()
            || needed
                .iter()
                .any(|e| gst::ElementFactory::find(e).is_none())
        {
            eprintln!("skipped: GStreamer or one of {needed:?} is missing");
            return;
        }
        let source = gst::parse::bin_from_description(
            "videotestsrc is-live=true pattern=red ! video/x-raw,width=1282,height=962,framerate=30/1 ! jpegenc",
            true,
        )
        .unwrap();
        let mode = StillMode {
            caps: gst::Caps::builder("image/jpeg")
                .field("width", 1282)
                .field("height", 962)
                .build(),
            jpeg: true,
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let tx = std::sync::Mutex::new(tx);
        let s = Shooter::start(
            source.upcast_ref(),
            Some(&mode),
            Box::new(move |w, h, px| {
                assert_eq!(px.len(), w as usize * h as usize * 4);
                let _ = tx.lock().unwrap().send((w, h));
            }),
            Box::new(|e| panic!("{e}")),
        )
        .unwrap();
        let (w, h) = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(w, PREVIEW_WIDTH);
        assert!((478..=482).contains(&h), "{h}");
        let photo = s.shoot().unwrap();
        assert_eq!((photo.width, photo.height), (1282, 962));
        assert_eq!(photo.rgb.len(), 1282 * 962 * 3);
        let last = &photo.rgb[photo.rgb.len() - 3..];
        assert!(last[0] > 200 && last[1] < 60 && last[2] < 60, "{last:?}");
        // Zoomed in: the middle, at the camera's own sharpness.
        if s.crop.is_some() {
            s.zoom(2.0);
            let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut size = (0, 0);
            while size != (642, 482) && std::time::Instant::now() < until {
                let p = s.shoot().unwrap();
                size = (p.width, p.height);
                assert_eq!(p.rgb.len(), size.0 as usize * size.1 as usize * 3);
            }
            assert_eq!(size, (642, 482));
        }
    }
}
