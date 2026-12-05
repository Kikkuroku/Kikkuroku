;; A component of two core modules, each with a linear memory it grows to 6 MiB when it
;; starts: 12 MiB in all, each within a limit of 8 MiB.
(component
  (core module $hog
    (memory 1)
    (func $grow
      (drop (memory.grow (i32.const 95))))
    (start $grow))
  (core instance (instantiate $hog))
  (core instance (instantiate $hog)))
