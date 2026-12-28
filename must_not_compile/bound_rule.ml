(* The same rule with a matched lookup answer as input. It must compile, which
   shows that the failure of naive_rule.ml is not a broken path or library. *)
open Agent_trace

let learn (answer : Binding.lookup_answer) : Known_recipient.t list =
  Known_recipient.from_lookup Iban answer
