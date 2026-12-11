//! Tray icon: StatusNotifierItem over D-Bus (`ksni`, pure Rust zbus). The icon colour is the state; the menu: "Holat: <text>
//! (DK-..)", "Versiya: ...", "Qayta ulash", "Til" (5 languages, saved), "Ilova haqida", "Chiqish". No windows, no notifications.
//! Works on KDE, Xfce, Cinnamon, MATE, LXQt, Budgie and Ubuntu GNOME (ubuntu-appindicators); plain GNOME needs the
//! "AppIndicator and KStatusNotifierItem Support" extension to show it (the app keeps working without it).
use crate::ctl::Cmd;
use crate::i18n::{tr, ALL, APP_NAME, K};
use crate::uptext::{ut, U};
use crate::view::View;
use ksni::menu::{RadioGroup, RadioItem, StandardItem, SubMenu};
use ksni::{Icon, MenuItem, ToolTip};
use tokio::sync::mpsc::UnboundedSender;

pub struct Tray {
    pub view: View,
    pub tx: UnboundedSender<Cmd>,
}

/// A filled circle in the state colour (ARGB32, network byte order), drawn at runtime: no icon files needed for the tray.
pub fn circle_icon(rgb: [u8; 3], size: i32) -> Icon {
    let mut data = Vec::with_capacity((size * size * 4) as usize);
    let c = (size as f32 - 1.0) / 2.0;
    let r = size as f32 / 2.0 - 1.0;
    for y in 0..size {
        for x in 0..size {
            let d = (((x as f32 - c).powi(2) + (y as f32 - c).powi(2)).sqrt() - r).clamp(-1.0, 1.0);
            let a = ((0.5 - d * 0.5) * 255.0) as u8; // 1px anti-aliased edge
            data.extend_from_slice(&[a, rgb[0], rgb[1], rgb[2]]);
        }
    }
    Icon {
        width: size,
        height: size,
        data,
    }
}

impl ksni::Tray for Tray {
    const MENU_ON_ACTIVATE: bool = true;

    fn id(&self) -> String {
        "ob-companion".into()
    }
    fn title(&self) -> String {
        APP_NAME.into()
    }
    fn icon_name(&self) -> String {
        String::new()
    }
    fn icon_pixmap(&self) -> Vec<Icon> {
        let c = self.view.colour();
        vec![circle_icon(c, 22), circle_icon(c, 32), circle_icon(c, 48)]
    }
    fn tool_tip(&self) -> ToolTip {
        ToolTip {
            title: APP_NAME.into(),
            description: self.view.label(),
            ..Default::default()
        }
    }
    fn menu(&self) -> Vec<MenuItem<Self>> {
        let l = self.view.lang();
        let up = &self.view.update;
        let busy = matches!(up.phase, "checking" | "downloading" | "installing");
        let update = self.view.update_page().map(str::to_string);
        // status and version lines are information; they become a link to the official page only when there is a new version
        let link = |url: Option<String>| -> Box<dyn Fn(&mut Self) + Send> {
            Box::new(move |_t: &mut Self| {
                if let Some(u) = &url {
                    open_url(u);
                }
            })
        };
        let host = self
            .view
            .update_url
            .as_deref()
            .and_then(ob_core::config::host_of)
            .unwrap_or("")
            .to_string();
        let about: Vec<MenuItem<Self>> = [
            format!("{APP_NAME} {}", self.view.version),
            tr(l, K::AboutDesc).to_string(),
            if host.is_empty() {
                String::new()
            } else {
                format!("{}: {host}", tr(l, K::AboutSite))
            },
        ]
        .into_iter()
        .filter(|t| !t.is_empty())
        .map(|label| {
            StandardItem {
                label,
                enabled: false,
                ..Default::default()
            }
            .into()
        })
        .collect();
        // automatic update (1.0.10): "check" while idle (the busy phase text instead while it runs), "update to X" when a
        // version is on offer, one info line for the result; nothing at all when the build has no automatic update
        let mut upd: Vec<MenuItem<Self>> = vec![];
        if self.view.update_on {
            let say =
                crate::uptext::status_text(l, up.phase, up.version.as_deref(), up.code.as_deref());
            upd.push(
                StandardItem {
                    label: if busy {
                        say.clone()
                    } else {
                        ut(l, U::Check, "")
                    },
                    enabled: !busy,
                    activate: Box::new(|t: &mut Self| {
                        let _ = t.tx.send(Cmd::UpdateCheck);
                    }),
                    ..Default::default()
                }
                .into(),
            );
            if up.phase == "available" {
                upd.push(
                    StandardItem {
                        label: ut(l, U::Apply, up.version.as_deref().unwrap_or("")),
                        activate: Box::new(|t: &mut Self| {
                            let _ = t.tx.send(Cmd::UpdateApply);
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
            if !busy && matches!(up.phase, "current" | "wait" | "failed") {
                upd.push(
                    StandardItem {
                        label: say,
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
            }
        }
        let mut menu: Vec<MenuItem<Self>> = vec![
            StandardItem {
                label: self.view.status_line(),
                enabled: update.is_some(),
                activate: link(update.clone()),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: self.view.version_line(),
                enabled: update.is_some(),
                activate: link(update),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: tr(l, K::MenuReconnect).into(),
                activate: Box::new(|t: &mut Self| {
                    let _ = t.tx.send(Cmd::Reconnect);
                }),
                ..Default::default()
            }
            .into(),
        ];
        menu.extend(upd);
        menu.extend([
            SubMenu {
                label: tr(l, K::MenuLanguage).into(),
                submenu: vec![RadioGroup {
                    selected: ALL.iter().position(|x| *x == l).unwrap_or(0),
                    select: Box::new(|t: &mut Self, i: usize| {
                        if let Some(lang) = ALL.get(i) {
                            // the daemon saves the choice and updates the view (every tray text follows)
                            let _ = t.tx.send(Cmd::Lang {
                                code: lang.code().into(),
                            });
                        }
                    }),
                    options: ALL
                        .iter()
                        .map(|x| RadioItem {
                            label: x.native_name().into(),
                            ..Default::default()
                        })
                        .collect(),
                }
                .into()],
                ..Default::default()
            }
            .into(),
            SubMenu {
                label: tr(l, K::MenuAbout).into(),
                submenu: about,
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: tr(l, K::MenuQuit).into(),
                activate: Box::new(|t: &mut Self| {
                    let _ = t.tx.send(Cmd::Quit);
                }),
                ..Default::default()
            }
            .into(),
        ]);
        menu
    }
}

/// Open the official update page in the default browser (a person clicked it). The child must not inherit our `tss` group
/// (setgid binary), and nothing of the page crosses back into the app.
fn open_url(url: &str) {
    use std::process::{Command, Stdio};
    let web = url.starts_with("https://") || url.starts_with("http://");
    if !web || url.len() > 300 || url.contains(char::is_whitespace) {
        return;
    }
    let _ = ob_platform_linux::harden::without_tss(&mut Command::new("xdg-open"))
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Lang;
    use crate::view::UiState;
    use ksni::Tray as _;

    #[test]
    fn icon_is_argb_and_round() {
        let i = circle_icon([1, 2, 3], 32);
        assert_eq!(i.data.len(), 32 * 32 * 4);
        assert_eq!(i.data[0], 0, "corner transparent");
        let mid = ((16 * 32 + 16) * 4) as usize;
        assert_eq!(&i.data[mid..mid + 4], &[255, 1, 2, 3], "centre opaque");
    }

    fn labels(t: &Tray) -> Vec<String> {
        t.menu()
            .into_iter()
            .map(|m| match m {
                MenuItem::Standard(s) => s.label,
                MenuItem::SubMenu(s) => format!("[{}]", s.label),
                _ => "?".into(),
            })
            .collect()
    }

    #[test]
    fn menu_is_status_version_reconnect_language_about_quit() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut t = Tray {
            view: View::new(Lang::Uz),
            tx,
        };
        for s in [UiState::Online, UiState::NoTpm, UiState::Offline] {
            t.view.state = s;
            let l = labels(&t);
            assert_eq!(l.len(), 6, "{l:?}");
            assert!(l[0].starts_with("Holat: "), "{l:?}");
            assert!(l[1].starts_with("Versiya: "), "{l:?}");
            assert_eq!(
                &l[2..],
                ["Qayta ulash", "[Til]", "[Ilova haqida]", "Chiqish"]
            );
        }
        t.view.state = UiState::NoTpm;
        assert_eq!(labels(&t)[0], "Holat: TPM 2.0 topilmadi (DK-TPM-0)");
    }

    #[test]
    fn version_row_and_language_follow_the_view() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut t = Tray {
            view: View::new(Lang::En),
            tx,
        };
        t.view.state = UiState::Online;
        t.view.version = "1.0.4".into();
        t.view.latest = Some("1.0.5".into());
        t.view.update_url = Some("https://openbudget.uz/".into());
        let l = labels(&t);
        assert_eq!(l[0], "Status: Online, new version available (DK-OK-1)");
        assert_eq!(l[1], "Version: 1.0.4 - new version available: 1.0.5");
        assert_eq!(&l[2..], ["Reconnect", "[Language]", "[About]", "Quit"]);
        // both lines are clickable only because a newer version exists
        match &t.menu()[1] {
            MenuItem::Standard(s) => assert!(s.enabled),
            _ => panic!(),
        }
        t.view.latest = Some("1.0.4".into());
        match &t.menu()[1] {
            MenuItem::Standard(s) => assert!(!s.enabled),
            _ => panic!(),
        }
        // language submenu: five native names, current one selected
        let menu = t.menu();
        let MenuItem::SubMenu(sm) = &menu[3] else {
            panic!()
        };
        let MenuItem::RadioGroup(g) = &sm.submenu[0] else {
            panic!()
        };
        assert_eq!(g.selected, 3);
        let names: Vec<&str> = g.options.iter().map(|o| o.label.as_str()).collect();
        assert_eq!(
            names,
            [
                "O\u{2018}zbekcha",
                "Ўзбекча",
                "Русский",
                "English",
                "Qaraqalpaqsha"
            ]
        );
        // About: name + version, description, site host
        let MenuItem::SubMenu(ab) = &menu[4] else {
            panic!()
        };
        let al: Vec<String> = ab
            .submenu
            .iter()
            .map(|m| match m {
                MenuItem::Standard(s) => s.label.clone(),
                _ => "?".into(),
            })
            .collect();
        assert_eq!(al[0], "Open Budget 1.0.4");
        assert!(al[1].starts_with("The official app"));
        assert_eq!(al[2], "Site: openbudget.uz");
    }

    /// 1.0.10: the update buttons exist only when the build has automatic update; the offer adds "Yangilash: X".
    #[test]
    fn update_menu_follows_the_update_state() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut t = Tray {
            view: View::new(Lang::Uz),
            tx,
        };
        t.view.state = UiState::Online;
        assert_eq!(
            labels(&t).len(),
            6,
            "no update items in a build without automatic update"
        );
        t.view.update_on = true;
        let l = labels(&t);
        assert_eq!(
            &l[2..4],
            ["Qayta ulash", "Yangilanishni tekshirish"],
            "{l:?}"
        );
        t.view.update = crate::view::UpdView {
            phase: "available",
            version: Some("1.0.10".into()),
            code: None,
        };
        let l = labels(&t);
        assert_eq!(
            &l[3..5],
            ["Yangilanishni tekshirish", "Yangilash: 1.0.10"],
            "{l:?}"
        );
        t.view.update = crate::view::UpdView {
            phase: "downloading",
            version: Some("1.0.10".into()),
            code: None,
        };
        match &t.menu()[3] {
            MenuItem::Standard(s) => assert!(
                !s.enabled && s.label.contains("1.0.10"),
                "busy: the check item is a disabled progress line"
            ),
            _ => panic!(),
        }
        t.view.update = crate::view::UpdView {
            phase: "failed",
            version: None,
            code: Some("E-UP-3".into()),
        };
        let l = labels(&t);
        assert_eq!(l[3], "Yangilanishni tekshirish");
        assert_eq!(l[4], "Yangilanmadi (E-UP-3)", "{l:?}");
    }
}
