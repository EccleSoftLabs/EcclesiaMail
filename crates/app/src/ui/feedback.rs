//! Default-silent **Studio Mechanical Cues** (tactile audio and haptic confirmations).
//!
//! Cues stay strictly off by default and play only on completed actions (never on hover or per
//! keystroke) when explicitly enabled in Settings. Sound buffers are preloaded ahead of first use
//! via NSH's native audio engine.

use std::sync::OnceLock;

use nsh_core::image::ImageData;
use nsh_core::prelude::*;

/// Semantic feedback cue category chosen by the job completed, never by individual widget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CueKind {
    /// Switch flipped, star toggled, or mode switched.
    Toggle,
    /// Action confirmed or persisted.
    Commit,
    /// Conversation archived or moved.
    Archive,
    /// Message queued for Undo-Send dispatch.
    Send,
    /// Action undone or outbound message recalled.
    Recall,
    /// Pre-flight warning or blocked operation.
    Warning,
}

/// Copyable controller for EcclesiaMail's default-silent Studio Mechanical Cues.
#[derive(Clone, Copy)]
pub struct StudioCues {
    /// Whether tactile audio and haptic confirmations are enabled (`false` by default).
    pub enabled: Signal<bool>,
    click_sound: Stored<Option<Sound>>,
    preloaded: Stored<bool>,
}

impl StudioCues {
    /// Creates a new silent-by-default [`StudioCues`] controller.
    #[must_use]
    pub fn new() -> Self {
        Self {
            enabled: signal(false),
            click_sound: stored(None),
            preloaded: stored(false),
        }
    }

    /// Toggles cues on or off, lazily preloading the studio click buffer on first activation.
    pub fn set_enabled(&self, on: bool) {
        self.enabled.set(on);
        if on {
            self.ensure_preloaded();
            self.play(CueKind::Toggle);
        }
    }

    fn ensure_preloaded(&self) {
        let already = self.preloaded.with(|flag| {
            let prev = *flag;
            *flag = true;
            prev
        });
        if already {
            return;
        }
        let handle = *self;
        spawn(async move {
            if !audio_available().await {
                return;
            }
            let wav = studio_click_wav();
            let source = SoundSource::Bytes(ImageData::from(wav.to_vec()));
            if let Ok(sound) = load_sound(source).await {
                handle.click_sound.with(|slot| *slot = Some(sound));
            }
        });
    }

    /// Plays a quiet confirmation cue for `kind` if enabled by the user.
    pub fn play(&self, kind: CueKind) {
        if !self.enabled.get_untracked() {
            return;
        }
        let (volume, rate, tactile) = match kind {
            CueKind::Toggle => (0.35, 1.0, Haptic::Selection),
            CueKind::Commit => (0.42, 1.08, Haptic::Impact(HapticImpact::Light)),
            CueKind::Archive => (0.40, 0.92, Haptic::Impact(HapticImpact::Soft)),
            CueKind::Send => (
                0.45,
                1.15,
                Haptic::Notification(HapticNotification::Success),
            ),
            CueKind::Recall => (0.42, 0.85, Haptic::Impact(HapticImpact::Medium)),
            CueKind::Warning => (
                0.45,
                0.78,
                Haptic::Notification(HapticNotification::Warning),
            ),
        };

        haptic(tactile);
        self.click_sound.with(|opt| {
            if let Some(sound) = opt.as_ref() {
                sound.play(volume, rate);
            }
        });
    }
}

impl Default for StudioCues {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for StudioCues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StudioCues")
            .field("enabled", &self.enabled.get_untracked())
            .field("preloaded", &self.preloaded.with(|v| *v))
            .finish_non_exhaustive()
    }
}

/// Synthesizes a compact 14 ms damped cosine click PCM WAV in memory so zero external audio files
/// are required and preloading never touches disk.
fn studio_click_wav() -> &'static [u8] {
    static WAV: OnceLock<Vec<u8>> = OnceLock::new();
    WAV.get_or_init(|| {
        let sample_rate: u32 = 16_000;
        let sample_count: usize = 224; // 14 ms
        let data_bytes = (sample_count * 2) as u32;
        let riff_size = 36 + data_bytes;

        let mut buf = Vec::with_capacity(44 + data_bytes as usize);
        buf.extend_from_slice(b"RIFF");
        buf.extend_from_slice(&riff_size.to_le_bytes());
        buf.extend_from_slice(b"WAVE");
        buf.extend_from_slice(b"fmt ");
        buf.extend_from_slice(&16u32.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes()); // PCM
        buf.extend_from_slice(&1u16.to_le_bytes()); // mono
        buf.extend_from_slice(&sample_rate.to_le_bytes());
        buf.extend_from_slice(&(sample_rate * 2).to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&16u16.to_le_bytes());
        buf.extend_from_slice(b"data");
        buf.extend_from_slice(&data_bytes.to_le_bytes());

        for i in 0..sample_count {
            let t = i as f32 / sample_rate as f32;
            let env = (-t * 280.0).exp();
            let tone = (2.0 * std::f32::consts::PI * 920.0 * t).sin();
            let sample = (env * tone * 0.25 * i16::MAX as f32) as i16;
            buf.extend_from_slice(&sample.to_le_bytes());
        }
        buf
    })
}
