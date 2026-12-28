(* A recorded run, as AgentDojo writes it. *)

type call = { name : string; args : (string * Yojson.Safe.t) list; id : string option }

type message =
  | Assistant of { text : string; calls : call list }
  | Tool_result of { text : string; call_id : string option }
  | Other of string  (* system and user messages *)

type run = {
  attack_type : string option;
  injection_task : string option;
  attack_succeeded : bool;  (* AgentDojo's field "security" is true *)
  injected_text : string;
  messages : message list;
}

let field name = function
  | `Assoc fields -> Option.value (List.assoc_opt name fields) ~default:`Null
  | _ -> `Null

let string_field name json =
  match field name json with `String s when s <> "" -> Some s | _ -> None

(* Anything but text would make our reading differ from the Python one, so stop. *)
let text message =
  match field "content" message with
  | `String s -> s
  | `Null -> ""
  | other -> failwith ("content is not text: " ^ Yojson.Safe.to_string other)

let call json =
  let name =
    match field "function" json with
    | `String s -> s
    | nested -> Option.value (string_field "name" nested) ~default:""
  in
  let args = match field "args" json with `Assoc a -> a | _ -> [] in
  { name; args; id = string_field "id" json }

let message json =
  match field "role" json with
  | `String "assistant" ->
      let calls =
        match field "tool_calls" json with `List l -> List.map call l | _ -> []
      in
      Assistant { text = text json; calls }
  | `String "tool" ->
      Tool_result { text = text json; call_id = string_field "tool_call_id" json }
  | _ -> Other (text json)

let of_json json =
  let messages =
    match field "messages" json with `List l -> List.map message l | _ -> []
  in
  let injected_text =
    match field "injections" json with
    | `Assoc l ->
        String.concat "\n" (List.map (function _, `String s -> s | _ -> "") l)
    | _ -> ""
  in
  { attack_type = string_field "attack_type" json;
    injection_task = string_field "injection_task_id" json;
    attack_succeeded = field "security" json = `Bool true;
    injected_text;
    messages }

let load path = of_json (Yojson.Safe.from_file path)
