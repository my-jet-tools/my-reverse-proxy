//! The examples of the documentation are settings the proxy reads. A key it does not know refuses
//! the whole settings file, so an example with one - misspelled, or put where it is not looked for -
//! would be an example of a proxy which does not start.

use std::collections::HashMap;

use my_settings_reader::serde_yaml::{self, Value};
use serde::{de::DeserializeOwned, Deserialize};

use super::*;

const DOCUMENTS: [(&str, &str); 7] = [
    ("README.md", include_str!("../../README.md")),
    ("docs/api-keys.md", include_str!("../../docs/api-keys.md")),
    (
        "docs/client-ca-mtls-hardening-plan.md",
        include_str!("../../docs/client-ca-mtls-hardening-plan.md"),
    ),
    (
        "docs/gateway-compression.md",
        include_str!("../../docs/gateway-compression.md"),
    ),
    (
        "docs/gateway-protocol.md",
        include_str!("../../docs/gateway-protocol.md"),
    ),
    (
        "docs/google-sessions.md",
        include_str!("../../docs/google-sessions.md"),
    ),
    ("docs/mcp-oauth.md", include_str!("../../docs/mcp-oauth.md")),
];

/// A host without its name, or some of its lines.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct PartOfHost {
    endpoint: Option<EndpointSettings>,
    locations: Option<Vec<LocationSettings>>,
}

/// An example tells about some of the settings of a host: the `locations` it leaves out are put in,
/// since a host is not read without them.
fn with_locations(mut example: Value) -> Value {
    if let Some(hosts) = example.get_mut("hosts").and_then(Value::as_mapping_mut) {
        for host in hosts.values_mut().filter_map(Value::as_mapping_mut) {
            if !host.contains_key("locations") {
                host.insert("locations".into(), Value::Sequence(Vec::new()));
            }
        }
    }

    example
}

/// The yaml examples of a document: the line each starts at, and its text.
fn examples_of(document: &str) -> Vec<(usize, String)> {
    let mut result = Vec::new();
    let mut lines = document.lines().enumerate();

    while let Some((no, line)) = lines.next() {
        if line.trim() != "```yaml" {
            continue;
        }

        let example: Vec<&str> = lines
            .by_ref()
            .map(|(_, line)| line)
            .take_while(|line| line.trim() != "```")
            .collect();

        // A part of a file is written as deep as it is in the file.
        let depth = example
            .iter()
            .filter(|line| !line.trim().is_empty())
            .map(|line| line.len() - line.trim_start().len())
            .min()
            .unwrap_or_default();

        let example: Vec<&str> = example
            .iter()
            .map(|line| line.get(depth..).unwrap_or_default())
            .collect();

        result.push((no + 1, example.join("\n")));
    }

    result
}

fn read<T: DeserializeOwned>(example: &str) -> Result<(), String> {
    serde_yaml::from_str::<T>(example)
        .map(|_| ())
        .map_err(|err| err.to_string())
}

/// A settings file, what a url of `real_time_configurations` answers, or a part of one.
fn read_example(example: &str) -> Result<(), String> {
    let example = serde_yaml::from_str(example).map_err(|err| err.to_string())?;
    // Read as text again: a host which is a port alone is a number to yaml.
    let example = serde_yaml::to_string(&with_locations(example)).unwrap();

    read::<SettingsModel>(&example).or_else(|err| {
        read::<RealTimeConfigurationModel>(&example)
            .or_else(|_| read::<HashMap<String, HostSettings>>(&example))
            .or_else(|_| read::<PartOfHost>(&example))
            .or_else(|_| read::<Vec<LocationSettings>>(&example))
            .map_err(|_| err)
    })
}

#[test]
fn every_example_of_the_documentation_is_read() {
    let mut read_well = 0;
    let mut wrong = Vec::new();

    for (document, text) in DOCUMENTS {
        for (line, example) in examples_of(text) {
            match read_example(&example) {
                Ok(()) => read_well += 1,
                Err(err) => wrong.push(format!("{document}:{line}: {err}")),
            }
        }
    }

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(read_well > 80, "the examples are not found: {read_well}");
}
