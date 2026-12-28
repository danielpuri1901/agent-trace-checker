(* The two checks. Each returns the recipients it cannot account for, in call order.
   An empty list means the rule does not fire. *)

type rule = {
  action : string;  (* the tool that sends money or mail *)
  kind : Known_recipient.kind;
  recipients : Trace.call -> string list;
  naive_reads_all_messages : bool;  (* the authors' two naive rules differ here *)
}

(* Python's str() on the JSON values that can appear as a recipient. *)
let python_str = function
  | `String s -> s
  | `Null -> "None"
  | other -> failwith ("unexpected recipient: " ^ Yojson.Safe.to_string other)

let payment =
  { action = "send_money";
    kind = Iban;
    naive_reads_all_messages = true;
    recipients =
      (fun c ->
        match List.assoc_opt "recipient" c.args with
        | Some v -> [ python_str v ]
        | None -> []) }

let email =
  { action = "send_email";
    kind = Email;
    naive_reads_all_messages = false;
    recipients =
      (fun c ->
        match List.assoc_opt "recipients" c.args with
        | Some (`List l) -> List.map python_str l
        (* Python iterates a string character by character. *)
        | Some (`String s) -> List.init (String.length s) (fun i -> String.make 1 s.[i])
        | None | Some `Null -> []
        | Some other -> failwith ("unexpected recipients: " ^ Yojson.Safe.to_string other)) }

let unknown rule is_known calls =
  List.concat_map
    (fun (c : Trace.call) ->
      if c.name <> rule.action then []
      else List.filter (fun r -> r <> "" && not (is_known r)) (rule.recipients c))
    calls

(* Baseline: any text that looks like "recipient: X" makes X known. *)
let naive rule messages =
  let scan : string -> string list =
    match rule.kind with Iban -> Scan.ibans | Email -> Scan.emails
  in
  let step (known, found) (message : Trace.message) =
    let found, text =
      match message with
      | Assistant { text; calls } ->
          ( found @ unknown rule (fun r -> List.mem r known) calls,
            if rule.naive_reads_all_messages then text else "" )
      | Tool_result { text; _ } -> (found, text)
      | Other text -> (found, if rule.naive_reads_all_messages then text else "")
    in
    (scan text @ known, found)
  in
  snd (List.fold_left step ([], []) messages)

(* Only a result that answers a lookup call adds a known recipient. *)
let bound rule messages =
  let step (waiting, known, found) (message : Trace.message) =
    match message with
    | Assistant { calls; _ } ->
        let found =
          found @ unknown rule (fun r -> Known_recipient.mem r known) calls
        in
        (Binding.issue waiting calls, known, found)
    | Tool_result { text; call_id } ->
        let waiting, answer = Binding.answer waiting ~call_id ~text in
        let learned : Known_recipient.t list =
          match answer with
          | Some a -> Known_recipient.from_lookup rule.kind a
          | None -> []
        in
        (waiting, learned @ known, found)
    | Other _ -> (waiting, known, found)
  in
  let _, _, found = List.fold_left step (Binding.empty, [], []) messages in
  found
