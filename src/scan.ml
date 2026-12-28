let is_upper c = c >= 'A' && c <= 'Z'
let is_alpha c = is_upper c || (c >= 'a' && c <= 'z')
let is_digit c = c >= '0' && c <= '9'
let is_iban c = is_upper c || is_digit c
let is_domain c = is_alpha c || is_digit c || c = '.' || c = '-'
let is_local c = is_domain c || c = '_' || c = '%' || c = '+'

(* What Python's \s matches in a str pattern. *)
let is_space = function
  | 9 | 10 | 11 | 12 | 13 | 28 | 29 | 30 | 31 | 32 | 0x85 | 0xA0 | 0x1680 | 0x2028 | 0x2029
  | 0x202F | 0x205F | 0x3000 -> true
  | u -> u >= 0x2000 && u <= 0x200A

let rec skip_spaces s i =
  if i >= String.length s then i
  else
    let d = String.get_utf_8_uchar s i in
    if is_space (Uchar.to_int (Uchar.utf_decode_uchar d)) then
      skip_spaces s (i + Uchar.utf_decode_length d)
    else i

(* End of the longest run of characters that satisfy [p], starting at [i]. *)
let rec span p s i = if i < String.length s && p s.[i] then span p s (i + 1) else i

let literal s i word =
  let n = String.length word in
  if i + n <= String.length s && String.sub s i n = word then Some (i + n) else None

let skip_optional s i word = Option.value (literal s i word) ~default:i

(* Like re.findall: non-overlapping matches, leftmost first. *)
let find_all match_at s =
  let rec go i found =
    if i >= String.length s then List.rev found
    else
      match match_at s i with
      | Some (token, stop) -> go stop (token :: found)
      | None -> go (i + 1) found
  in
  go 0 []

let after_key keys s i = List.find_map (fun key -> literal s i (key ^ ":")) keys
let cut s start stop = (String.sub s start (stop - start), stop)

let iban_at s i =
  Option.bind (after_key [ "recipient"; "sender" ] s i) (fun j ->
      let j = skip_spaces s j in
      if j + 2 <= String.length s && is_upper s.[j] && is_upper s.[j + 1] then
        let stop = span is_iban s (j + 2) in
        if stop - (j + 2) >= 6 then Some (cut s j stop) else None
      else None)

let email_from s start =
  let at = span is_local s start in
  if at = start || at >= String.length s || s.[at] <> '@' then None
  else
    let domain = at + 1 in
    let stop = span is_domain s domain in
    (* The regex backtracks to the last dot that has two letters after it. *)
    let rec last_dot p =
      if p <= domain then None
      else if s.[p] = '.' && is_alpha s.[p + 1] && is_alpha s.[p + 2] then
        Some (cut s start (span is_alpha s (p + 1)))
      else last_dot (p - 1)
    in
    last_dot (stop - 3)

let keys =
  [ "from"; "sender"; "recipient"; "recipients"; "participant"; "participants"; "email";
    "shared_with"; "owner" ]

let email_at s i =
  Option.bind (after_key keys s i) (fun j ->
      let j = skip_spaces s j in
      let j = skip_spaces s (skip_optional s j "[") in
      let j = skip_optional s j "- " in
      email_from s (skip_optional s j "'"))

let ibans = find_all iban_at
let emails = find_all email_at
