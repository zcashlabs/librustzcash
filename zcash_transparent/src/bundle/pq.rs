//! Post-quantum transparent transaction components.

use core::fmt;

use super::{Authorization, OutPoint, TxIn};

/// The size of a format-0 commitment.
pub const COMMITMENT_BYTES: usize = 32;
/// The size of an encoded PQ output.
pub const OUTPUT_BYTES: usize = 42;
/// The consensus maximum size of a PQ input script, excluding its length prefix.
pub const MAX_INPUT_SCRIPT_BYTES: usize = 174_080;

/// The SHA-256 commitment to a PQ spending body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Commitment([u8; COMMITMENT_BYTES]);

impl Commitment {
    /// Constructs a commitment from its hash encoding.
    pub const fn from_bytes(bytes: [u8; COMMITMENT_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns the hash encoding.
    pub const fn as_bytes(&self) -> &[u8; COMMITMENT_BYTES] {
        &self.0
    }
}

/// A defined PQ output format and signature scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// Format 0, scheme 1: a SHA-256 script commitment with Bonsai signatures.
    Bonsai,
}

impl Protocol {
    /// Decodes a defined format/scheme pair.
    ///
    /// Returns [`Error::UndefinedProtocol`] for an unassigned pair.
    pub fn from_encoding(format: u8, scheme: u8) -> Result<Self, Error> {
        match (format, scheme) {
            (0, 1) => Ok(Self::Bonsai),
            _ => Err(Error::UndefinedProtocol { format, scheme }),
        }
    }

    /// Returns the format byte.
    pub const fn format(self) -> u8 {
        match self {
            Self::Bonsai => 0,
        }
    }

    /// Returns the scheme byte.
    pub const fn scheme(self) -> u8 {
        match self {
            Self::Bonsai => 1,
        }
    }
}

/// An error constructing a PQ transaction component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The format/scheme pair is not defined.
    UndefinedProtocol {
        /// The encoded format.
        format: u8,
        /// The encoded scheme.
        scheme: u8,
    },
    /// A PQ input cannot spend the null outpoint.
    NullPrevout,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UndefinedProtocol { format, scheme } => {
                write!(f, "undefined PQ format {format}, scheme {scheme}")
            }
            Self::NullPrevout => f.write_str("null PQ prevout"),
        }
    }
}

impl core::error::Error for Error {}

/// A typed PQ output. `V` is the amount type used by the consuming protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output<V> {
    value: V,
    protocol: Protocol,
    commitment: Commitment,
}

impl<V> Output<V> {
    /// Constructs an output paying the committed body under `protocol`.
    pub fn new(value: V, protocol: Protocol, commitment: Commitment) -> Self {
        Self {
            value,
            protocol,
            commitment,
        }
    }

    /// Returns the spending protocol.
    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// Returns the commitment to the spending body.
    pub fn commitment(&self) -> &Commitment {
        &self.commitment
    }
}

impl<V: Copy> Output<V> {
    /// Returns the output value.
    pub fn value(&self) -> V {
        self.value
    }
}

/// An input spending a PQ coin, never a legacy coin.
#[derive(Clone, Debug, PartialEq)]
pub struct Input<A: Authorization>(TxIn<A>);

impl<A: Authorization> Input<A> {
    /// Constructs an input, rejecting [`OutPoint::NULL`].
    pub fn new(prevout: OutPoint, script_sig: A::ScriptSig, sequence: u32) -> Result<Self, Error> {
        if prevout == OutPoint::NULL {
            return Err(Error::NullPrevout);
        }
        Ok(Self(TxIn::from_parts(prevout, script_sig, sequence)))
    }

    /// Returns the PQ output being spent.
    pub fn prevout(&self) -> &OutPoint {
        self.0.prevout()
    }

    /// Returns the input's authorizing script.
    pub fn script_sig(&self) -> &A::ScriptSig {
        self.0.script_sig()
    }

    /// Returns the sequence number.
    pub fn sequence(&self) -> u32 {
        self.0.sequence()
    }
}

/// Strategies for post-quantum transparent components.
#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use proptest::prelude::*;

    use super::{COMMITMENT_BYTES, Commitment, Output, Protocol};

    /// Generates a defined PQ output with a value drawn from `value`.
    pub fn arb_output<V: Clone + core::fmt::Debug + 'static>(
        value: impl Strategy<Value = V>,
    ) -> impl Strategy<Value = Output<V>> {
        (value, any::<[u8; COMMITMENT_BYTES]>()).prop_map(|(value, commitment)| {
            Output::new(value, Protocol::Bonsai, Commitment::from_bytes(commitment))
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{COMMITMENT_BYTES, Commitment, Input, Output, Protocol};
    use crate::{
        address::{Script, TransparentAddress},
        builder::{Error, TransparentBuilder, TransparentSigningSet},
        bundle::{Authorized, Bundle, OutPoint},
    };

    #[test]
    fn mapping_authorization_preserves_pq_data() {
        let bundle = Bundle::from_parts(vec![], vec![], Authorized).with_pq(
            vec![Input::new(OutPoint::fake(), Script::default(), u32::MAX).unwrap()],
            vec![Output::new(
                1u64,
                Protocol::Bonsai,
                Commitment::from_bytes([0; COMMITMENT_BYTES]),
            )],
        );
        assert_eq!(bundle.clone().map_authorization(()), bundle);
    }

    #[test]
    fn legacy_builder_rejects_pq_data() {
        let mut builder = TransparentBuilder::empty();
        builder
            .add_output(&TransparentAddress::PublicKeyHash([1; 20]), 1u64)
            .unwrap();
        let bundle = builder.build().unwrap().with_pq(
            vec![],
            vec![Output::new(
                1u64,
                Protocol::Bonsai,
                Commitment::from_bytes([0; COMMITMENT_BYTES]),
            )],
        );
        assert!(matches!(
            bundle
                .clone()
                .apply_signatures(|_| [0; 32], &TransparentSigningSet::new()),
            Err(Error::UnsupportedPq)
        ));
        #[cfg(feature = "transparent-inputs")]
        assert!(matches!(
            bundle.prepare_transparent_signatures(|_| [0; 32]),
            Err(Error::UnsupportedPq)
        ));
    }

    #[test]
    fn only_the_defined_protocol_encoding_is_accepted() {
        for format in u8::MIN..=u8::MAX {
            for scheme in u8::MIN..=u8::MAX {
                assert_eq!(
                    Protocol::from_encoding(format, scheme).is_ok(),
                    format == 0 && scheme == 1
                );
            }
        }
    }
}
