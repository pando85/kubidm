use super::*;
use crate::https::views::admin::example::EVIL;

fn html(form: NewDelegationForm, problem: Option<Problem>) -> String {
    NewDelegationFormView {
        draft: Draft {
            form,
            problem,
            refusal: None,
        },
    }
    .render()
    .expect("render")
}

#[test]
fn nothing_is_chosen_at_first() {
    let html = html(NewDelegationForm::default(), None);
    assert!(!html.contains(" checked") && !html.contains("is-invalid"));
    assert_eq!(html.matches(" autofocus").count(), 1);
    for template in DelegationTemplate::ALL {
        assert!(html.contains(&format!("value=\"{}\"", template.name())));
    }
    assert!(html.contains("can sign in as them"));
}

#[test]
fn an_error_keeps_what_was_entered() {
    for (field, id) in [
        (Field::Receiver, "receiver-err"),
        (Field::Template, "template-err"),
        (Field::Scope, "scope-err"),
    ] {
        let form = NewDelegationForm {
            receiver: EVIL.to_string(),
            template: "user_admin".to_string(),
            scope: "staff".to_string(),
        };
        let words = "Something is wrong.";
        let html = html(form, Some(Problem { field, words }));
        assert!(html.contains(&format!("id=\"{id}\"")) && html.contains(words));
        assert_eq!(html.matches(" autofocus").count(), 1, "{field:?}");
        assert_eq!(html.matches(" checked").count(), 1);
        assert!(html.contains("value=\"staff\"") && !html.contains("<script>"));
    }
}

/// Everything that the server can say about a new delegation has words of its own.
#[test]
fn every_refusal_has_words() {
    for err in [
        OperationError::DG0001DelegationUnknownTemplate,
        OperationError::DG0002DelegationHighPrivilegeGroup,
        OperationError::DG0003DelegationBuiltinGroup,
        OperationError::DG0004DelegationNotAGroup,
        OperationError::DG0005DelegationReceiverIsScope,
        OperationError::DG0006DelegationAlreadyExists,
        OperationError::DG0007DelegationScopeIsReceiver,
        OperationError::DG0009DelegationEntryManaged,
        OperationError::DG0010DelegationDynamicGroup,
    ] {
        assert!(
            Problem::of(&err).is_some() || refusal_of_groups(&err).is_some(),
            "{err:?}"
        );
    }
}
