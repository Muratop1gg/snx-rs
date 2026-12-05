use std::io::{BufRead, Write, stdin, stdout};

use anyhow::anyhow;
use secrecy::SecretString;
use serde_json::{Value, json};
use snxcore::{
    model::{
        PromptInfo,
        params::{NotificationLevel, TunnelParams},
        proto::{GatewayInformation, LoginOption},
    },
    prompt::{CombinedInput, NotificationCategory, SaveOffer, SecurePrompt},
};

/// Machine-readable mode for a parent process: one JSON event per line on stdout, one answer per line on stdin.
pub fn emit(event: Value) {
    let mut out = stdout().lock();
    let _ = writeln!(out, "{event}");
    let _ = out.flush();
}

pub fn emit_login_options(info: &GatewayInformation) {
    let mut options = info
        .login_options_data
        .clone()
        .map(|data| data.login_options_list)
        .unwrap_or_default();

    if options.is_empty() {
        options.insert(String::new(), LoginOption::unspecified());
    }

    let options = options
        .into_values()
        .filter(|opt| opt.show_realm != 0)
        .map(|opt| {
            json!({
                "id": opt.id,
                "name": opt.display_name,
                "factors": opt.factors.into_values().map(|f| f.factor_type).collect::<Vec<_>>(),
            })
        })
        .collect::<Vec<_>>();

    emit(json!({ "event": "login_options", "options": options }));
}

pub struct JsonPrompt;

impl JsonPrompt {
    async fn ask(&self, prompt: PromptInfo, secure: bool) -> anyhow::Result<String> {
        emit(json!({
            "event": "prompt",
            "secure": secure,
            "header": prompt.header,
            "prompt": prompt.prompt,
            "default": prompt.default_entry,
        }));

        tokio::task::spawn_blocking(|| {
            let mut line = String::new();
            if stdin().lock().read_line(&mut line)? == 0 {
                return Err(anyhow!(i18n::tr!("error-no-tty")));
            }
            Ok(line.trim_end_matches(['\r', '\n']).to_owned())
        })
        .await?
    }
}

impl SecurePrompt for JsonPrompt {
    async fn get_secure_input(&self, prompt: PromptInfo) -> anyhow::Result<String> {
        self.ask(prompt, true).await
    }

    async fn get_plain_input(&self, prompt: PromptInfo) -> anyhow::Result<String> {
        self.ask(prompt, false).await
    }

    async fn get_combined_input(
        &self,
        prompt: PromptInfo,
        user_name_prompt: Option<PromptInfo>,
        _save: Option<SaveOffer>,
    ) -> anyhow::Result<CombinedInput> {
        let user_name = match user_name_prompt {
            Some(user_name_prompt) => Some(self.ask(user_name_prompt, false).await?),
            None => None,
        };

        let secret: SecretString = self.ask(prompt, true).await?.into();

        Ok(CombinedInput {
            user_name,
            secret,
            save: None,
        })
    }

    async fn show_notification(
        &self,
        summary: &str,
        message: &str,
        _category: NotificationCategory,
        _level: NotificationLevel,
    ) -> anyhow::Result<()> {
        emit(json!({ "event": "notification", "summary": summary, "message": message }));
        Ok(())
    }
}

pub fn connected_event(params: &TunnelParams, info: &impl serde::Serialize) -> Value {
    json!({
        "event": "connected",
        "socks_proxy": params.socks_proxy,
        "info": info,
    })
}
