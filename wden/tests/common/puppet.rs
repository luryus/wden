use cursive::{
    XY,
    backends::puppet::observed::ObservedScreen,
    event::Event,
    reexports::crossbeam_channel::{Receiver, RecvTimeoutError, SendError, Sender},
};
use std::time::{Duration, Instant};

pub fn wait_until_string_visible(
    needle: &str,
    recv: &Receiver<ObservedScreen>,
) -> Result<ObservedScreen, RecvTimeoutError> {
    const TIMEOUT: Duration = Duration::from_secs(15);
    let deadline = Instant::now() + TIMEOUT;

    while Instant::now() < deadline {
        let r = recv.recv_deadline(deadline)?;
        if !r.find_occurences(needle).is_empty() {
            return Ok(r);
        }
    }

    Err(RecvTimeoutError::Timeout)
}

pub fn send_string(
    text: &str,
    sender: &Sender<Option<Event>>,
) -> Result<(), SendError<Option<Event>>> {
    for c in text.chars() {
        let ev = Some(Event::Char(c));
        sender.send(ev)?;
    }
    Ok(())
}

pub struct PuppetUi {
    pub input: Sender<Option<Event>>,
    pub output: Receiver<ObservedScreen>,
    task: tokio::task::JoinHandle<()>,
}

impl PuppetUi {
    pub async fn close(self) -> anyhow::Result<()> {
        self.input.send(Some(Event::Exit))?;
        tokio::time::timeout(Duration::from_secs(5), self.task).await??;
        Ok(())
    }
}

pub fn launch_ui(
    profile: String,
    server: Option<wden::bitwarden::server::ServerConfiguration>,
    always_refresh: bool,
) -> anyhow::Result<PuppetUi> {
    let (tx, rx) = cursive::reexports::crossbeam_channel::bounded(1);
    let task = tokio::task::spawn_blocking(move || {
        let siv = cursive::CursiveRunnable::new::<std::convert::Infallible, _>(move || {
            let backend = cursive::backends::puppet::Backend::init(Some(cursive::XY::new(80, 60)));
            tx.send((backend.input(), backend.stream())).unwrap();
            Ok(backend)
        });
        wden::ui::launch::launch_with_cursive(siv, profile, server, false, always_refresh);
    });
    let (input, output) = rx.recv_timeout(Duration::from_secs(10))?;
    Ok(PuppetUi {
        input,
        output,
        task,
    })
}

pub fn click_position(
    pos: XY<usize>,
    sender: &Sender<Option<Event>>,
) -> Result<(), SendError<Option<Event>>> {
    sender.send(Some(Event::Mouse {
        offset: XY::zero(),
        position: pos,
        event: cursive::event::MouseEvent::Press(cursive::event::MouseButton::Left),
    }))?;
    sender.send(Some(Event::Mouse {
        offset: XY::zero(),
        position: pos,
        event: cursive::event::MouseEvent::Release(cursive::event::MouseButton::Left),
    }))?;
    Ok(())
}
