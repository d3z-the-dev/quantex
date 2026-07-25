module Quantex.Internal.Impossible (
  impossible,
) where

import GHC.Stack (HasCallStack)

impossible :: HasCallStack => String -> a
impossible = error
