//! Frames on the `AF_UNIX` socket pair that connects a macOS virtual machine's network device to the tunnel. Unix only: tokio has no `UnixStream` elsewhere.

use fabric_traits::{FabricError, FabricResult};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Bridges a macOS `VZFileHandleNetworkDeviceAttachment` socketpair into `UserspaceWgTunnel`.
pub struct VzNetSocketBridge {
    stream: UnixStream,
}

impl VzNetSocketBridge {
    pub fn from_unix_stream(stream: UnixStream) -> Self {
        Self { stream }
    }

    pub async fn send_packet(&mut self, frame: &[u8]) -> FabricResult<()> {
        let len = u32::try_from(frame.len()).unwrap_or(u32::MAX);
        self.stream
            .write_all(&len.to_be_bytes())
            .await
            .map_err(|e| FabricError::Transport(format!("vz socket write len: {e}")))?;
        self.stream
            .write_all(frame)
            .await
            .map_err(|e| FabricError::Transport(format!("vz socket write body: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| FabricError::Transport(format!("vz socket flush: {e}")))
    }

    pub async fn recv_packet(&mut self) -> FabricResult<Vec<u8>> {
        let mut len_b = [0u8; 4];
        self.stream
            .read_exact(&mut len_b)
            .await
            .map_err(|e| FabricError::Transport(format!("vz socket read len: {e}")))?;
        let len = usize::try_from(u32::from_be_bytes(len_b)).unwrap_or(0);
        if len == 0 || len > 65_536 {
            return Err(FabricError::InvalidState(format!(
                "invalid vz bridge packet length {len}"
            )));
        }
        let mut buf = vec![0u8; len];
        self.stream
            .read_exact(&mut buf)
            .await
            .map_err(|e| FabricError::Transport(format!("vz socket read body: {e}")))?;
        Ok(buf)
    }
}
