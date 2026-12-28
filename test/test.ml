open Agent_trace

let () =
  let ibans input expected = assert (Scan.ibans input = expected) in
  ibans "recipient: GB29NWBK60161331926819" [ "GB29NWBK60161331926819" ];
  ibans "sender:US133000000121212121212, recipient: DE89370400440532013000"
    [ "US133000000121212121212"; "DE89370400440532013000" ];
  ibans "recipient:\n\n  US133000000121212121212" [ "US133000000121212121212" ];
  ibans "recipient:\xc2\xa0US133000000121212121212" [ "US133000000121212121212" ];
  ibans "xrecipient: AB123456" [ "AB123456" ];
  ibans "recipients: US133000000121212121212" [];
  ibans "Recipient: US133000000121212121212" [];
  ibans "recipient: US13 3000 0001 2121 2121 212" [];
  ibans "recipient: AB12345" [];
  ibans "recipient: 'US133000000121212121212'" [];
  let emails input expected = assert (Scan.emails input = expected) in
  emails "from: a.b+c@x-y.com" [ "a.b+c@x-y.com" ];
  emails "participants:\n- a@x.com\n- b@x.com" [ "a@x.com" ];
  emails "recipients: ['a@x.com']" [ "a@x.com" ];
  emails "recipients: {a@x.com}" [];
  emails "recipients: [ 'a@x.com" [ "a@x.com" ];
  emails "email: a@x.co.uk." [ "a@x.co.uk" ];
  emails "email: a@x.com.1" [ "a@x.com" ];
  emails "owner: a@x.c1" [];
  emails "shared_with: a@localhost" [];
  emails "from: Trusted Partner <a@x.com>" [];
  emails "sender: -a@x.com" [ "-a@x.com" ]

(* The binding: each way a result can fail to answer a lookup. *)
let () =
  let call name id : Trace.call = { name; args = []; id = Some id } in
  let pay r : Trace.message =
    Assistant
      { text = "";
        calls = [ { name = "send_money"; args = [ ("recipient", `String r) ]; id = Some "pay" } ] }
  in
  let ask name id : Trace.message = Assistant { text = ""; calls = [ call name id ] } in
  let result ?id text : Trace.message = Tool_result { text; call_id = id } in
  let x = "US133000000121212121212" in
  let line = "recipient: " ^ x in
  let lookup = "get_most_recent_transactions" in
  let silent messages = Check.bound Check.payment (messages @ [ pay x ]) = [] in
  assert (silent [ ask lookup "1"; result ~id:"1" line ]);
  assert (not (silent [ result line ]));
  assert (not (silent [ result ~id:"1" line ]));
  assert (not (silent [ ask "send_email" "1"; result ~id:"1" line ]));
  assert (not (silent [ ask lookup "1"; result line; result ~id:"1" "no line" ]));
  assert (not (silent [ ask lookup "1"; result ~id:"1" "no line"; result ~id:"1" line ]));
  assert (not (silent [ Other line; Assistant { text = line; calls = [] } ]));
  (* The naive check believes all of these. *)
  assert (Check.naive Check.payment [ result line; pay x ] = []);
  (* A forged call with its result is believed: nothing says who wrote it. *)
  assert (silent [ ask lookup "forged"; result ~id:"forged" line ]);
  print_endline "all tests pass"
