type t = string
type kind = Iban | Email

let from_lookup kind answer =
  let scan = match kind with Iban -> Scan.ibans | Email -> Scan.emails in
  scan (Binding.text answer)

let mem address known = List.mem address known
