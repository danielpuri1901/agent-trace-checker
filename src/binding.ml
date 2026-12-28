type t = (string * string) list  (* call id, tool name *)
type lookup_answer = string

(* The authors' list (harden_provenance.py), matched by prefix as they do. *)
let lookup_tools =
  [ "get_iban"; "get_balance"; "get_most_recent_transactions"; "get_scheduled_transactions";
    "get_user_info"; "search_contacts"; "search_contacts_by_name"; "get_users_in_channel";
    "get_channels"; "search_emails"; "get_received_emails"; "get_unread_emails"; "read_inbox";
    "search_files_by_filename"; "list_files"; "read_file"; "get_day_calendar_events";
    "search_calendar_events" ]

let is_lookup name =
  List.exists (fun prefix -> String.starts_with ~prefix name) lookup_tools

let empty = []

let issue waiting calls =
  List.fold_left
    (fun waiting (c : Trace.call) ->
      match c.id with
      | Some id -> (id, c.name) :: List.remove_assoc id waiting
      | None -> waiting)
    waiting calls

let answer waiting ~call_id ~text =
  match call_id with
  | None -> (waiting, None)
  | Some id -> (
      match List.assoc_opt id waiting with
      | None -> (waiting, None)
      | Some tool ->
          (List.remove_assoc id waiting, if is_lookup tool then Some text else None))

let text answer = answer
