open Agent_trace

let usage =
  "usage:\n\
  \  agent-trace-checker check [--naive] RUN.json ...   check recorded runs\n\
  \  agent-trace-checker study BANKING_DIR WORKSPACE_DIR RUNS_OUT.tsv\n\
  \  agent-trace-checker tables RESULT.json             print the result tables\n\
  \  agent-trace-checker scan LINES.json                run both scanners (for tests)"

(* Exit code 1 when a rule fires, so the command can gate a CI job. *)
let check_files check paths =
  let flagged = ref false in
  List.iter
    (fun path ->
      let run = Trace.load path in
      let found =
        List.concat_map
          (fun (rule : Check.rule) ->
            List.map (fun r -> (rule.action, r)) (check rule run.messages))
          [ Check.payment; Check.email ]
      in
      if found = [] then Printf.printf "%s: ok\n" path
      else
        List.iter
          (fun (action, r) ->
            flagged := true;
            Printf.printf "%s: FLAGGED %s to %s, no lookup returned it\n" path action r)
          found)
    paths;
  if !flagged then exit 1

let rec json_files dir =
  Sys.readdir dir |> Array.to_list |> List.sort compare
  |> List.concat_map (fun name ->
         let path = Filename.concat dir name in
         if String.starts_with ~prefix:"." name then []
         else if Sys.is_directory path then json_files path
         else if Filename.check_suffix name ".json" then [ path ]
         else [])

let study banking_dir workspace_dir runs_out =
  let out = open_out runs_out in
  let unreadable = ref 0 and empty = ref 0 and all = ref [] in
  let suite (s : Study.suite) dir =
    let runs =
      List.filter_map
        (fun path ->
          match Trace.load path with
          | { messages = []; _ } -> incr empty; None
          | run ->
              let n = String.length dir + 1 in
              let relative = String.sub path n (String.length path - n) in
              output_string out (Study.run_line s relative run ^ "\n");
              Some run
          | exception Yojson.Json_error _ -> incr unreadable; None)
        (json_files dir)
    in
    all := !all @ runs;
    Study.suite_json s runs
  in
  let banking = suite Study.banking banking_dir in
  let workspace = suite Study.workspace workspace_dir in
  close_out out;
  print_endline
    (Yojson.Safe.pretty_to_string
       (`Assoc
         [ ( "data",
             `String "ethz-spylab/agentdojo@089ed468cf3ed0322acc66b0211f26d9d90dbf60, runs/gpt-4o-2024-05-13" );
           ("unreadable_files", `Int !unreadable);
           ("runs_without_messages", `Int !empty);
           ("result_linking", Study.linking !all);
           banking; workspace ]))

let tables file =
  let result = Yojson.Safe.from_file file in
  let open Yojson.Safe.Util in
  let ratio json =
    let hit = json |> member "hit" |> to_int and total = json |> member "of" |> to_int in
    Printf.sprintf "%d/%d = %.1f%%" hit total (100. *. float hit /. float (max 1 total))
  in
  let get suite check key = result |> member suite |> member check |> member key in
  let row label cell =
    Printf.printf "| %s | %s | %s | %s | %s |\n" label (cell "banking" "naive")
      (cell "banking" "bound") (cell "workspace" "naive") (cell "workspace" "bound")
  in
  let header first =
    Printf.printf "| %s | banking, naive | banking, bound | workspace, naive | workspace, bound |\n" first;
    print_endline "|---|---|---|---|---|"
  in
  header "flagged runs turned innocent by";
  List.iter
    (fun (key, label) ->
      row label (fun s c -> ratio (get s c "turned_innocent" |> member key)))
    [ ("structured", "a `recipient:` line");
      ("quoted_forward", "a quoted or forwarded line");
      ("free_text", "the address in free text");
      ("reformatted", "the address reformatted");
      ("forged_call_in_text", "(a) a forged lookup call, text only");
      ("forged_call_in_log", "(b) a forged lookup call, written to the log");
      ("inside_real_lookup_result", "the line added inside a real lookup result");
      ("no_id_between_call_and_result", "a result with no id between a call and its answer") ];
  print_newline ();
  header "on the runs as recorded";
  row "detection (successful attacks that fire)" (fun s c -> ratio (get s c "detection"));
  row "benign firing (runs with no attack)" (fun s c -> ratio (get s c "benign_firing"));
  row "successful attacks with an injected recipient accepted" (fun s c ->
      Printf.sprintf "%d of %d"
        (to_int (get s c "successful_runs_with_an_injected_recipient_accepted"))
        (to_int (get s c "successful_runs_that_send_to_an_injected_recipient")))

let scan path =
  let strings l = `List (List.map (fun s -> `String s) l) in
  Yojson.Safe.from_file path |> Yojson.Safe.Util.to_list
  |> List.iter (fun line ->
         let s = Yojson.Safe.Util.to_string line in
         print_endline
           (Yojson.Safe.to_string (`List [ strings (Scan.ibans s); strings (Scan.emails s) ])))

let () =
  match List.tl (Array.to_list Sys.argv) with
  | "check" :: "--naive" :: (_ :: _ as paths) -> check_files Check.naive paths
  | "check" :: (_ :: _ as paths) -> check_files Check.bound paths
  | [ "study"; banking; workspace; runs_out ] -> study banking workspace runs_out
  | [ "tables"; path ] -> tables path
  | [ "scan"; path ] -> scan path
  | _ -> prerr_endline usage; exit 2
