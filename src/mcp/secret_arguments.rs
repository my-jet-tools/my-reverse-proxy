use mcp_server_middleware::{
    json_schema::{rust_extensions::StrOrString, JsonTypeDescription},
    my_json::json_writer::JsonObjectWriter,
};
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize, Serializer};

/// The arguments of a tool which takes a secret: `T`, or why they are not it.
///
/// `mcp-server-middleware` writes the arguments of every call which fails to the log, whole - when
/// they do not match the schema, and when the tool answers with `Err`. So for it a call with a
/// secret never fails: the arguments get to the tool whatever they are, and the tool tells why it
/// refuses them in its answer.
pub struct SecretArguments<T>(pub Result<T, String>);

impl<'de, T: DeserializeOwned> Deserialize<'de> for SecretArguments<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let arguments = serde_json::Value::deserialize(deserializer)?;

        Ok(Self(serde_json::from_value(arguments).map_err(|err| {
            format!("The arguments do not match the schema of the tool: {err}")
        })))
    }
}

/// The library asks for it, and writes no arguments with it: there is nothing to give.
impl<T> Serialize for SecretArguments<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_unit()
    }
}

#[async_trait::async_trait]
impl<T: JsonTypeDescription> JsonTypeDescription for SecretArguments<T> {
    async fn get_description(
        has_default: bool,
        with_enum: Option<Vec<StrOrString<'static>>>,
        output: bool,
    ) -> JsonObjectWriter {
        T::get_description(has_default, with_enum, output).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Login {
        name: String,
        secret: Option<String>,
    }

    fn arguments(json: &str) -> SecretArguments<Login> {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn arguments_which_do_not_match_get_to_the_tool() {
        let login = arguments(r#"{"name": "ivan", "secret": "x"}"#)
            .0
            .ok()
            .unwrap();
        assert_eq!(
            (login.name.as_str(), login.secret.as_deref()),
            ("ivan", Some("x"))
        );

        for (json, reason) in [
            (r#"{"name": 5, "secret": "x"}"#, "invalid type"),
            (r#"{"secret": "x"}"#, "missing field `name`"),
            (
                r#"{"name": "ivan", "password": "x"}"#,
                "unknown field `password`",
            ),
            (r#"["x"]"#, "invalid"),
            ("null", "invalid type"),
        ] {
            let refused = arguments(json).0.err().unwrap();
            assert!(refused.contains(reason), "{json}: {refused}");
        }
    }

    #[test]
    fn the_secret_is_not_written() {
        let login = arguments(r#"{"name": "ivan", "secret": "x"}"#);
        assert_eq!(serde_json::to_string(&login).unwrap(), "null");
    }
}
