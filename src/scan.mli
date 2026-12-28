(* Hand-written equivalents of the two Python regular expressions in the authors' scripts. *)

(* (?:recipient|sender):\s*([A-Z]{2}[0-9A-Z]{6,}) *)
val ibans : string -> string list

(* (?:from|sender|recipients?|participants?|email|shared_with|owner):\s*\[?\s*(?:- )?'?(EMAIL) *)
val emails : string -> string list
