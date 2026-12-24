// domain separation: the encoded array ["tacit v1 <purpose>", ...context] every *dih*rivation, seal and encryption takes
use ciborium::value::Value;

use crate::cbor;
use crate::error::Result;

#[derive(Clone, Copy)]
pub enum Purpose {
    ContentKeySeal,
    Content,
    ContentCommit,
    FactorKey,
    RecoverySlotKey,
    RecoveryShareSeal,
    PasswordShareMask,
    PasswordSigner,
    RecoveryKeySigner,
    TableSignature,
    TableCosign,
    EntrySignature,
    SummarySignature,
    RequestLog,
}

impl Purpose {
    fn name(self) -> &'static str {
        match self {
            Purpose::ContentKeySeal => "tacit v1 content-key seal",
            Purpose::Content => "tacit v1 content",
            Purpose::ContentCommit => "tacit v1 content commit",
            Purpose::FactorKey => "tacit v1 factor key",
            Purpose::RecoverySlotKey => "tacit v1 recovery slot key",
            Purpose::RecoveryShareSeal => "tacit v1 recovery share seal",
            Purpose::PasswordShareMask => "tacit v1 password share mask",
            Purpose::PasswordSigner => "tacit v1 password signer",
            Purpose::RecoveryKeySigner => "tacit v1 recovery key signer",
            Purpose::TableSignature => "tacit v1 table signature",
            Purpose::TableCosign => "tacit v1 table cosign",
            Purpose::EntrySignature => "tacit v1 entry signature",
            Purpose::SummarySignature => "tacit v1 summary signature",
            Purpose::RequestLog => "tacit v1 request log",
        }
    }
}

pub fn encode(purpose: Purpose, context: Vec<Value>) -> Result<Vec<u8>> {
    let mut items = vec![Value::Text(purpose.name().into())];
    items.extend(context);
    cbor::encode(&Value::Array(items))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_purpose_then_context() {
        let got = encode(
            Purpose::ContentCommit,
            vec![Value::Bytes(vec![1; 16]), Value::from(1), Value::from(0)],
        )
        .unwrap();
        // 84 = array of 4, 77 = text of 23, 50 = bytes of 16
        let mut want = vec![0x84, 0x77];
        want.extend(b"tacit v1 content commit");
        want.push(0x50);
        want.extend([1u8; 16]);
        want.extend([1, 0]);
        assert_eq!(got, want);
    }

    #[test]
    fn purposes_are_all_dihfrent() {
        let all = [
            Purpose::ContentKeySeal,
            Purpose::Content,
            Purpose::ContentCommit,
            Purpose::FactorKey,
            Purpose::RecoverySlotKey,
            Purpose::RecoveryShareSeal,
            Purpose::PasswordShareMask,
            Purpose::PasswordSigner,
            Purpose::RecoveryKeySigner,
            Purpose::TableSignature,
            Purpose::TableCosign,
            Purpose::EntrySignature,
            Purpose::SummarySignature,
        ];
        let mut names: Vec<_> = all.iter().map(|p| p.name()).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), all.len());
    }
}
