use serde::*;

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct ModifyHttpHeadersSettings {
    pub add: Option<AddHttpHeadersSettings>,
    pub remove: Option<RemoveHttpHeadersSettings>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct AddHeaderSettingsModel {
    pub name: String,
    pub value: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct AddHttpHeadersSettings {
    pub request: Option<Vec<AddHeaderSettingsModel>>,
    pub response: Option<Vec<AddHeaderSettingsModel>>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct RemoveHttpHeadersSettings {
    pub request: Option<Vec<String>>,
    pub response: Option<Vec<String>>,
}

impl ModifyHttpHeadersSettings {
    /// A name no header can have - with a space or a `:` in it - would spoil the head of every
    /// request or answer it is added to, and one to remove would remove nothing.
    pub fn check_names(&self) -> Result<(), String> {
        let add = self.add.as_ref();
        let remove = self.remove.as_ref();

        let added = [
            add.and_then(|add| add.request.as_ref()),
            add.and_then(|add| add.response.as_ref()),
        ]
        .into_iter()
        .flatten()
        .flatten()
        .map(|header| &header.name);

        let removed = [
            remove.and_then(|remove| remove.request.as_ref()),
            remove.and_then(|remove| remove.response.as_ref()),
        ]
        .into_iter()
        .flatten()
        .flatten();

        for name in added.chain(removed) {
            if hyper::header::HeaderName::from_bytes(name.as_bytes()).is_err() {
                return Err(format!(
                    "modify_http_headers: '{name}' can not be the name of a header"
                ));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_no_header_can_have_is_told() {
        let settings = |place: &str, name: &str| -> ModifyHttpHeadersSettings {
            let header = match place {
                "add" => format!("{{name: '{name}', value: x}}"),
                _ => format!("'{name}'"),
            };

            serde_yaml::from_str(&format!(
                "{place}:\n  request: [{header}]\n  response: [{header}]\n"
            ))
            .unwrap()
        };

        for place in ["add", "remove"] {
            for name in ["X-Real-IP", "x_user", "Server"] {
                assert_eq!(settings(place, name).check_names(), Ok(()));
            }

            for name in ["X User", "X-User:", "X-User ", "", "X-\u{e9}"] {
                let err = settings(place, name).check_names().unwrap_err();
                assert!(err.contains(&format!("'{name}'")), "{err}");
            }
        }

        assert_eq!(ModifyHttpHeadersSettings::default().check_names(), Ok(()));
    }
}
