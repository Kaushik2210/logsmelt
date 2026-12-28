//! AWS CloudTrail records, by the CloudTrail User Guide:
//! - Fields: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
//! - Identities: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html
//! - Sign-in: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html
//!
//! The OCSF side follows https://github.com/ocsf/examples/tree/main/mappings/markdown/AWS/v1.5.0/CloudTrail
//! where OCSF 1.10.0 has not replaced a field. All records are made up.
mod common;
use common::{event, event_with, options, reason_with};
use logsmelt_core::{Format, Line, Options, Reason, detect};
use serde_json::{Value, json};

fn cloudtrail() -> Options {
    Options { format: Format::from_name("cloudtrail"), ..options() }
}

/// An IAM user's API call, changed by the fields in `changes`. Null removes a field.
fn record(changes: Value) -> Value {
    let mut record = json!({
        "eventVersion": "1.11",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "AIDAEXAMPLEALICE",
            "arn": "arn:aws:iam::111122223333:user/alice",
            "accountId": "111122223333",
            "accessKeyId": "AKIAEXAMPLEALICE",
            "userName": "alice"
        },
        "eventTime": "2026-12-25T10:00:00Z",
        "eventSource": "s3.amazonaws.com",
        "eventName": "CreateBucket",
        "awsRegion": "eu-west-1",
        "sourceIPAddress": "203.0.113.9",
        "userAgent": "aws-cli/2.30",
        "requestParameters": {"bucketName": "reports"},
        "responseElements": null,
        "requestID": "REQ1",
        "eventID": "11111111-2222-3333-4444-555555555555",
        "readOnly": false,
        "eventType": "AwsApiCall",
        "managementEvent": true,
        "recipientAccountId": "111122223333",
        "eventCategory": "Management"
    });
    for (name, value) in changes.as_object().unwrap() {
        if value.is_null() {
            record.as_object_mut().unwrap().remove(name);
        } else {
            record[name] = value.clone();
        }
    }
    record
}

fn read(changes: Value) -> Value {
    event_with(record(changes).to_string().as_bytes(), &cloudtrail())
}

fn iam(name: &str, parameters: Value) -> Value {
    read(json!({"eventSource": "iam.amazonaws.com", "eventName": name, "requestParameters": parameters}))
}

#[test]
fn an_api_call_becomes_api_activity() {
    let line = record(json!({})).to_string();
    assert_eq!(detect(&Line::new(line.as_bytes())).map(Format::name), Some("cloudtrail"));
    let event = event(&line);
    assert_eq!(event["class_uid"], 6003);
    assert_eq!(event["category_uid"], 6);
    assert_eq!(event["type_uid"], 600_301);
    assert_eq!(event["severity_id"], 1);
    assert_eq!(event["time"], 1_798_192_800_000_i64);
    assert_eq!((&event["status_id"], &event["status"]), (&json!(1), &json!("Success")));
    assert_eq!(event["message"], "CreateBucket");
    assert_eq!(
        event["metadata"],
        json!({
            "version": "1.10.0",
            "profiles": ["cloud"],
            "product": {"name": "CloudTrail", "vendor_name": "AWS", "feature": {"name": "Management"}},
            "uid": "11111111-2222-3333-4444-555555555555",
            "event_code": "AwsApiCall",
            "log_format": "cloudtrail",
            "log_version": "1.11",
            "original_time": "2026-12-25T10:00:00Z"
        })
    );
    assert_eq!(
        event["actor"],
        json!({
            "user": {
                "name": "alice",
                "uid": "arn:aws:iam::111122223333:user/alice",
                "uid_alt": "AIDAEXAMPLEALICE",
                "type_id": 99,
                "type": "IAMUser",
                "account": {"uid": "111122223333"}
            },
            "session": {"credential_uid": "AKIAEXAMPLEALICE"}
        })
    );
    assert_eq!(
        event["api"],
        json!({
            "operation": "CreateBucket",
            "service": {"name": "s3.amazonaws.com"},
            "request": {"uid": "REQ1", "data": {"bucketName": "reports"}}
        })
    );
    assert_eq!(event["cloud"], json!({"provider": "AWS", "region": "eu-west-1", "account": {"uid": "111122223333"}}));
    assert_eq!(event["src_endpoint"], json!({"ip": "203.0.113.9"}));
    assert_eq!(event["http_request"], json!({"user_agent": "aws-cli/2.30"}));
    assert_eq!(event["raw_data"], line);
    // What has no place in OCSF keeps AWS's name and JSON type.
    assert_eq!(event["unmapped"], json!({"record": {"readOnly": false, "managementEvent": true}}));
}

#[test]
fn a_failed_call_says_why() {
    // errorCode: "The AWS service error if the request returns an error."
    let event = read(json!({"errorCode": "AccessDenied", "errorMessage": "User is not authorized"}));
    assert_eq!(event["status"], "Failure");
    assert_eq!(event["status_code"], "AccessDenied");
    assert_eq!(event["status_detail"], "User is not authorized");
    assert_eq!(event["api"]["response"], json!({"error": "AccessDenied", "error_message": "User is not authorized"}));
}

#[test]
fn activities_come_from_the_first_word_of_the_name() {
    for (name, id) in [
        ("CreateBucket", 1),
        ("RunInstances", 1),
        ("GetObject", 2),
        ("DescribeInstances", 2),
        ("BatchGetItem", 2),
        ("ListBuckets", 5),
        ("PutObject", 3),
        ("UpdateTrail", 3),
        ("StopLogging", 3),
        ("AuthorizeSecurityGroupIngress", 99),
        ("DeleteTrail", 4),
        ("TerminateInstances", 4),
        ("BatchDeleteImage", 4),
        // Contains "Get" and "Create", but does neither.
        ("CancelGetCreate", 99),
        ("Getaway", 99),
        ("AssumeRole", 99),
    ] {
        let event = read(json!({"eventName": name}));
        assert_eq!(event["activity_id"], id, "{name}");
        assert_eq!(event.get("activity_name"), (id == 99).then_some(&json!(name)), "{name}");
    }
}

#[test]
fn an_assumed_role_keeps_its_session_and_role() {
    let event = read(json!({"userIdentity": {
        "type": "AssumedRole",
        "principalId": "AROAEXAMPLE:deploy",
        "arn": "arn:aws:sts::111122223333:assumed-role/Admin/deploy",
        "accountId": "111122223333",
        "accessKeyId": "ASIAEXAMPLE",
        "sessionContext": {
            "sessionIssuer": {
                "type": "Role",
                "principalId": "AROAEXAMPLE",
                "arn": "arn:aws:iam::111122223333:role/Admin",
                "accountId": "111122223333",
                "userName": "Admin"
            },
            "webIdFederationData": {},
            "attributes": {"creationDate": "2026-12-25T09:00:00Z", "mfaAuthenticated": "true"},
            "sourceIdentity": "bob"
        },
        "invokedBy": "cloudformation.amazonaws.com"
    }}));
    let actor = &event["actor"];
    // An assumed role has no userName, and the role's name is not the user's.
    assert!(actor["user"].get("name").is_none());
    assert_eq!(actor["user"]["uid"], "arn:aws:sts::111122223333:assumed-role/Admin/deploy");
    assert_eq!(
        actor["session"],
        json!({
            "created_time": 1_798_189_200_000_i64,
            "credential_uid": "ASIAEXAMPLE",
            "is_mfa": true,
            "issuer": "arn:aws:iam::111122223333:role/Admin"
        })
    );
    assert_eq!(
        actor["iam_role"],
        json!({
            "name": "Admin",
            "uid": "arn:aws:iam::111122223333:role/Admin",
            "uid_alt": "AROAEXAMPLE",
            "account": {"uid": "111122223333"}
        })
    );
    assert_eq!(actor["application"], json!({"name": "cloudformation.amazonaws.com"}));
    assert_eq!(event["unmapped"]["record"]["userIdentity"], json!({"sessionContext": {"sourceIdentity": "bob"}}));
}

#[test]
fn the_issuer_of_a_federated_user_is_not_a_role() {
    let event = read(json!({"userIdentity": {
        "type": "FederatedUser",
        "arn": "arn:aws:sts::111122223333:federated-user/alice",
        "sessionContext": {"sessionIssuer": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/issuer"}}
    }}));
    assert!(event["actor"].get("iam_role").is_none());
    assert_eq!(event["actor"]["session"]["issuer"], "arn:aws:iam::111122223333:user/issuer");
    assert_eq!(
        event["unmapped"]["record"]["userIdentity"]["sessionContext"]["sessionIssuer"],
        json!({"type": "IAMUser"})
    );
}

#[test]
fn identity_providers_are_named() {
    let web = read(json!({"userIdentity": {
        "type": "WebIdentityUser", "principalId": "p", "userName": "u", "identityProvider": "accounts.example.com"
    }}));
    assert_eq!(web["actor"]["idp"], json!({"name": "accounts.example.com"}));
    // Without an ARN, the principal is the best identifier there is.
    assert_eq!(web["actor"]["user"]["uid"], "p");
}

#[test]
fn aws_services_may_act_and_have_names_instead_of_addresses() {
    // sourceIPAddress: "For services in AWS, only the DNS name is displayed."
    let service = read(json!({
        "eventType": "AwsServiceEvent",
        "userIdentity": {"type": "AWSService", "invokedBy": "ecs.amazonaws.com"},
        "sourceIPAddress": "ecs.amazonaws.com",
        "userAgent": "ecs.amazonaws.com"
    }));
    assert_eq!(service["src_endpoint"], json!({"domain": "ecs.amazonaws.com"}));
    assert_eq!(service["actor"], json!({"application": {"name": "ecs.amazonaws.com"}}));
    assert_eq!(service["unmapped"]["record"]["userIdentity"], json!({"type": "AWSService"}));
    // Nobody asked for it, so nothing says how a request ended.
    assert!(service.get("status").is_none());
    // "For events originated by AWS, this field is usually AWS Internal/#"
    let internal = read(json!({"sourceIPAddress": "AWS Internal"}));
    assert_eq!(internal["src_endpoint"], json!({"name": "AWS Internal"}));
}

#[test]
fn an_identity_without_a_name_is_flagged() {
    let event = read(json!({"userIdentity": {"type": "Unknown"}}));
    assert_eq!(event["actor"]["user"], json!({"name": "unknown", "type_id": 99, "type": "Unknown"}));
    assert_eq!(event["unmapped"]["user_missing"], true);
}

#[test]
fn optional_fields_have_their_place() {
    let event = read(json!({
        "apiVersion": "2006-03-01",
        "responseElements": {"location": "eu"},
        "sharedEventID": "SHARED",
        "vpcEndpointId": "vpce-1",
        "resources": [
            {"ARN": "arn:aws:s3:::reports", "accountId": "111122223333", "type": "AWS::S3::Bucket"},
            {"ARN": "arn:aws:s3:::reports/a"}
        ],
        "tlsDetails": {"tlsVersion": "TLSv1.3"},
        "additionalEventData": {"n": [1, 2.5, null, {"x": "\u{1b}"}]}
    }));
    assert_eq!(event["api"]["version"], "2006-03-01");
    assert_eq!(event["api"]["response"], json!({"data": {"location": "eu"}}));
    assert_eq!(event["metadata"]["correlation_uid"], "SHARED");
    assert_eq!(event["src_endpoint"], json!({"ip": "203.0.113.9", "uid": "vpce-1"}));
    assert_eq!(
        event["resources"],
        json!([
            {"uid": "arn:aws:s3:::reports", "type": "AWS::S3::Bucket", "owner": {"account": {"uid": "111122223333"}}},
            {"uid": "arn:aws:s3:::reports/a"}
        ])
    );
    let rest = &event["unmapped"]["record"];
    assert_eq!(rest["tlsDetails"], json!({"tlsVersion": "TLSv1.3"}));
    assert_eq!(rest["additionalEventData"], json!({"n": [1, 2.5, null, {"x": "\u{1b}"}]}));
    assert_eq!(event["unmapped"]["parse_warnings"], json!(["control_characters"]));
}

#[test]
fn resources_that_do_not_fit_stay_whole() {
    let listed = json!([{"ARN": "a", "type": "t"}, {"ARNPrefix": "arn:aws:s3:::reports/", "type": "AWS::S3::Object"}]);
    let event = read(json!({"resources": listed}));
    assert!(event.get("resources").is_none());
    assert_eq!(event["unmapped"]["record"]["resources"], listed);
}

#[test]
fn a_request_without_an_id_keeps_its_parameters() {
    // OCSF requires request.uid.
    let event = read(json!({"requestID": null}));
    assert!(event["api"].get("request").is_none());
    assert_eq!(event["unmapped"]["record"]["requestParameters"], json!({"bucketName": "reports"}));
}

fn login(changes: Value) -> Value {
    let mut fields = json!({
        "eventSource": "signin.amazonaws.com",
        "eventName": "ConsoleLogin",
        "eventType": "AwsConsoleSignIn",
        "requestParameters": null,
        "requestID": null,
        "responseElements": {"ConsoleLogin": "Success"},
        "additionalEventData": {"LoginTo": "https://console.aws.amazon.com/", "MobileVersion": "No", "MFAUsed": "Yes"}
    });
    fields.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
    read(fields)
}

#[test]
fn a_console_login_is_an_authentication() {
    let event = login(json!({}));
    assert_eq!((&event["class_uid"], &event["type_uid"]), (&json!(3002), &json!(300_201)));
    assert_eq!(event["status"], "Success");
    assert_eq!(event["user"], event["actor"]["user"]);
    assert_eq!(event["user"]["name"], "alice");
    assert_eq!(event["is_mfa"], true);
    assert_eq!(event["service"], json!({"name": "signin.amazonaws.com"}));
    let rest = &event["unmapped"]["record"]["additionalEventData"];
    assert_eq!(rest, &json!({"LoginTo": "https://console.aws.amazon.com/", "MobileVersion": "No"}));
}

#[test]
fn a_failed_console_login_has_no_error_code() {
    let event = login(json!({
        "errorMessage": "Failed authentication",
        "responseElements": {"ConsoleLogin": "Failure"},
        "additionalEventData": {"MFAUsed": "No"}
    }));
    assert_eq!((&event["status_id"], &event["status_detail"]), (&json!(2), &json!("Failed authentication")));
    assert_eq!(event["is_mfa"], false);
}

#[test]
fn a_hidden_user_name_is_not_a_name() {
    // "The userName field contains the string HIDDEN_DUE_TO_SECURITY_REASONS when the recorded event is a
    // console sign-in failure caused by incorrect user name input."
    let event = login(json!({
        "userIdentity": {
            "type": "IAMUser", "accountId": "111122223333", "accessKeyId": "",
            "userName": "HIDDEN_DUE_TO_SECURITY_REASONS"
        },
        "errorMessage": "No username found in supplied account",
        "responseElements": {"ConsoleLogin": "Failure"}
    }));
    assert_eq!(event["user"], json!({"type_id": 99, "type": "IAMUser", "account": {"uid": "111122223333"}}));
    assert_eq!(
        event["unmapped"]["record"]["userIdentity"],
        json!({"accessKeyId": "", "userName": "HIDDEN_DUE_TO_SECURITY_REASONS"})
    );
}

#[test]
fn only_the_sign_in_service_logs_users_in() {
    let event = read(json!({"eventName": "ConsoleLogin", "eventSource": "other.amazonaws.com"}));
    assert_eq!(event["class_uid"], 6003);
}

#[test]
fn changes_to_users_are_user_management() {
    for (name, id) in [
        ("CreateUser", 1),
        ("UpdateUser", 2),
        ("DeleteUser", 3),
        ("UpdateLoginProfile", 9),
        ("AttachUserPolicy", 10),
        ("DetachUserPolicy", 11),
        ("EnableMFADevice", 12),
        ("DeactivateMFADevice", 13),
        ("CreateAccessKey", 18),
        ("DeleteAccessKey", 19),
        ("CreateLoginProfile", 99),
    ] {
        let event = iam(name, json!({"userName": "mallory"}));
        assert_eq!((&event["class_uid"], &event["activity_id"]), (&json!(3007), &json!(id)), "{name}");
        assert_eq!(event["user"], json!({"name": "mallory"}), "{name}");
        assert_eq!(event["actor"]["user"]["name"], "alice");
    }
    let attach = iam("AttachUserPolicy", json!({"userName": "m", "policyArn": "arn:aws:iam::aws:policy/Admin"}));
    assert_eq!(attach["policies"], json!([{"uid": "arn:aws:iam::aws:policy/Admin"}]));
    // Reading about a user changes nothing.
    assert_eq!(iam("GetUser", json!({"userName": "mallory"}))["class_uid"], 6003);
}

#[test]
fn leaving_out_the_user_name_means_oneself() {
    // https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateAccessKey.html: "If you do not specify a
    // user name, IAM determines the user name implicitly based on the AWS access key ID signing the request."
    for name in ["CreateAccessKey", "ChangePassword"] {
        let event = iam(name, Value::Null);
        assert_eq!((&event["class_uid"], &event["user"]["name"]), (&json!(3007), &json!("alice")), "{name}");
    }
    // A refused call may lack its parameters, so the user stays unknown.
    let denied = read(json!({
        "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "requestParameters": null,
        "errorCode": "AccessDenied"
    }));
    assert_eq!(denied["class_uid"], 6003);
    assert_eq!(iam("CreateUser", Value::Null)["class_uid"], 6003);
}

#[test]
fn changes_to_groups_are_group_management() {
    for (name, id) in [
        ("AddUserToGroup", 3),
        ("RemoveUserFromGroup", 4),
        ("DeleteGroup", 5),
        ("CreateGroup", 6),
        ("UpdateGroup", 9),
        ("AttachGroupPolicy", 10),
        ("DetachGroupPolicy", 11),
    ] {
        let event = iam(name, json!({"groupName": "admins"}));
        assert_eq!((&event["class_uid"], &event["activity_id"]), (&json!(3006), &json!(id)), "{name}");
        assert_eq!(event["group"], json!({"name": "admins"}), "{name}");
    }
    let added = iam("AddUserToGroup", json!({"groupName": "admins", "userName": "mallory"}));
    assert_eq!(added["users"], json!([{"name": "mallory"}]));
    assert_eq!(iam("CreateGroup", Value::Null)["class_uid"], 6003);
}

#[test]
fn insights_and_incomplete_records_are_base_events() {
    // https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-insights-fields-trails.html
    let line = json!({
        "eventVersion": "1.11", "eventTime": "2026-12-25T10:00:00Z", "awsRegion": "eu-west-1", "eventID": "E",
        "eventType": "AwsCloudTrailInsight", "recipientAccountId": "111122223333", "sharedEventID": "S",
        "insightDetails": {"state": "Start", "insightType": "ApiCallRateInsight"}, "eventCategory": "Insight"
    });
    let insight = event(&line.to_string());
    assert_eq!((&insight["class_uid"], &insight["message"]), (&json!(0), &json!("AwsCloudTrailInsight")));
    assert_eq!(insight["cloud"]["region"], "eu-west-1");
    assert_eq!(insight["unmapped"]["record"]["insightDetails"]["state"], "Start");

    let nowhere = read(json!({"sourceIPAddress": null}));
    assert_eq!((&nowhere["class_uid"], &nowhere["api"]["operation"]), (&json!(0), &json!("CreateBucket")));
    assert_eq!(nowhere["unmapped"]["record"]["userAgent"], "aws-cli/2.30");
}

#[test]
fn the_major_version_must_be_known() {
    // "AWS ... recommends that you create an equal-to comparison on the major version."
    let reason =
        |version: Value| reason_with(record(json!({"eventVersion": version})).to_string().as_bytes(), &cloudtrail());
    assert_eq!(read(json!({"eventVersion": "1.99", "newField": [1]}))["unmapped"]["record"]["newField"], json!([1]));
    assert_eq!(reason(json!("2.0")), Reason::UnsupportedVersion);
    assert_eq!(reason(json!("10.0")), Reason::UnsupportedVersion);
    assert_eq!(reason(Value::Null), Reason::MissingFields);
    assert_eq!(reason(json!(1.11)), Reason::MissingFields);
}

#[test]
fn a_record_needs_a_real_time() {
    let reason = |time: Value| reason_with(record(json!({"eventTime": time})).to_string().as_bytes(), &cloudtrail());
    assert_eq!(reason(Value::Null), Reason::MissingFields);
    assert_eq!(reason(json!("2026-02-30T10:00:00Z")), Reason::BadTimestamp);
    assert_eq!(reason(json!("2026-12-25T10:00:00Z and more")), Reason::BadTimestamp);
    // "The date and time the request was completed, in coordinated universal time (UTC)."
    assert_eq!(reason(json!("2026-12-25T10:00:00")), Reason::BadTimestamp);
}

#[test]
fn other_json_is_not_cloudtrail() {
    // S3 notifications and Kinesis batches look alike, down to the Records list around them.
    for line in [
        r#"{"eventVersion":"2.1","eventSource":"aws:s3","awsRegion":"us-east-1","eventTime":"1970-01-01T00:00:00.000Z","eventName":"ObjectCreated:Put"}"#,
        r#"{"kinesis":{},"eventSource":"aws:kinesis","eventVersion":"1.0","eventID":"x","eventName":"aws:kinesis:record","awsRegion":"us-east-1"}"#,
        r#"{"a":1}"#,
        "{}",
        "{",
        "[]",
    ] {
        assert_eq!(detect(&Line::new(line.as_bytes())), None, "{line}");
        assert_eq!(reason_with(line.as_bytes(), &options()), Reason::UnknownFormat, "{line}");
    }
}

#[test]
fn a_pretty_printed_record_reads_the_same() {
    let compact = event(&record(json!({})).to_string());
    let line = serde_json::to_string_pretty(&record(json!({}))).unwrap();
    let mut pretty = event(&line);
    assert_eq!(pretty["raw_data"], line);
    pretty["raw_data"] = compact["raw_data"].clone();
    assert_eq!(pretty, compact);
}

#[test]
fn a_base_event_lists_the_profile_its_actor_needs() {
    // OCSF gives API classes an actor of their own, and other events only with the host profile.
    let profiles = |event: Value| event["metadata"]["profiles"].clone();
    let without_source = read(json!({"sourceIPAddress": null}));
    assert_eq!(without_source["class_uid"], 0);
    assert!(without_source["actor"].is_object());
    assert_eq!(profiles(without_source), json!(["host", "cloud"]));
    assert_eq!(profiles(read(json!({}))), json!(["cloud"]));
    assert_eq!(profiles(read(json!({"sourceIPAddress": null, "userIdentity": null}))), json!(["cloud"]));
}
