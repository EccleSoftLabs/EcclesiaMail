//! EcclesiaMail reusable pure-Rust UI design system layer.
//!
//! All feature screens compose strictly from this module (`controls`, `overlays`, `list_dialog`,
//! `icons`, `glass`, `motion`, `feedback`) and never restyle raw `nsh_base` controls or embed
//! literal hex colors.

pub mod controls;
pub mod feedback;
pub mod glass;
pub mod icons;
pub mod list_dialog;
pub mod motion;
pub mod overlays;
pub mod provider_icons;
pub mod window_controls;

pub use controls::{
    BadgeTone, ButtonVariant, ControlSize, ui_alert, ui_app_icon_tile, ui_avatar, ui_avatar_tinted,
    ui_badge, ui_badge_reactive, ui_button, ui_button_icon_sized, ui_card, ui_email_cta_button,
    ui_empty_state, ui_icon_button, ui_icon_button_sized, ui_icon_pack_tile, ui_inline_link,
    ui_input, ui_input_spellcheck, ui_kbd, ui_mini_theme_preview, ui_nav_icon_row, ui_nav_row,
    ui_nav_row_custom_icon, ui_progress, ui_section_header, ui_select, ui_separator, ui_spinner,
    ui_switch, ui_tab, ui_tabs, ui_textarea, ui_theme_chip, ui_theme_family_preview,
    ui_tinted_icon_button, ui_tinted_icon_button_reactive, ui_unread_dot,
};
pub use feedback::{CueKind, StudioCues};
pub use glass::{floating_popup_style, opaque_canvas, shell_rail_surface};
pub use icons::{
    UiIcon, brand_mark, dynamic_icon, icon, icon_in_pack, icon_tinted, monochrome_icon,
    semantic_icon_color, sidebar_color_adaptive, sized_dynamic_icon, sized_icon,
    sized_icon_in_pack, sized_icon_tinted, ui_inline_arrow, ui_step_tick,
};
pub use list_dialog::{
    BACKDROP_TEST_ID, DIALOG_BODY_PAD_X, DIALOG_BODY_PAD_Y, DIALOG_CLOSE_DIAMETER,
    DIALOG_CORNER_GAP, DIALOG_CORNER_RADIUS, DIALOG_HEADER_PAD_Y, DialogPlacement,
    PALETTE_TOP_OFFSET, PALETTE_WIDTH, dialog_body, dialog_card, dialog_close_button,
    dialog_close_inline_button, dialog_header, dismissible_dialog, list_dialog_lazy, style_command,
};
pub use motion::{
    BASE_MS, FAST_MS, ICON_PRESS_SCALE, INSTANT_MS, PRESS_SCALE, SLOW_MS,
    animate_structural_layout, structural_spring, with_press_motion, with_row_motion,
};
pub use nsh_ui;
pub use overlays::{
    ToastController, ToastItem, ui_color_menu_item, ui_context_menu, ui_hover_card, ui_menu,
    ui_menu_item, ui_menu_separator, ui_popover, ui_sheet, ui_submenu, ui_submenu_with_icon,
    ui_tooltip,
};
pub use provider_icons::{provider_logo, provider_logo_source};
pub use window_controls::{app_title_bar_options, ui_window_controls};
