use crate::{layer_fields::JsonFields, scapy_json, tshark_json};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PacketProjection {
    pub(crate) frame: JsonFields,
    pub(crate) layers: Vec<LayerProjection>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LayerProjection {
    pub(crate) kind: String,
    pub(crate) fields: JsonFields,
}

impl PacketProjection {
    pub(crate) fn push_layer(&mut self, kind: impl Into<String>, fields: JsonFields) {
        if !fields.is_empty() {
            self.layers.push(LayerProjection {
                kind: kind.into(),
                fields,
            });
        }
    }

    // The existing standalone JSON output remains available in its flat form.
    pub(crate) fn into_flat_fields(self) -> JsonFields {
        let mut fields = self.frame;
        for layer in self.layers {
            for (name, values) in layer.fields {
                fields.entry(name).or_default().extend(values);
            }
        }
        fields
    }
}

pub(crate) type Packets = Vec<PacketProjection>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum Reference {
    #[default]
    Tshark,
    Scapy,
}

pub(crate) enum ReferenceError {
    Unsupported(String),
    Internal(String),
}

impl From<ReferenceError> for String {
    fn from(error: ReferenceError) -> Self {
        match error {
            ReferenceError::Unsupported(reason) | ReferenceError::Internal(reason) => reason,
        }
    }
}

impl Reference {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Tshark => "TShark",
            Self::Scapy => "Scapy",
        }
    }

    pub(crate) fn read(
        self,
        path: &Path,
        verify_checksums: bool,
    ) -> Result<Packets, ReferenceError> {
        match self {
            Self::Tshark => {
                let capture = tshark_json::run_tshark_json(path, verify_checksums)
                    .map_err(ReferenceError::Internal)?;
                if capture.capture_events != 0 && capture.packets.is_empty() {
                    return Err(ReferenceError::Unsupported(
                        "capture contains only non-packet events".into(),
                    ));
                }
                Ok(capture.packets)
            }
            Self::Scapy => scapy_json::run_scapy(path),
        }
    }
}
