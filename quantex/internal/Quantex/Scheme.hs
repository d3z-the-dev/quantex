module Quantex.Scheme (
  Scheme (..),
  name,
  fromName,
) where

import Control.Applicative ((<|>))
import Quantex.Scheme.MLDSA (MLDSA)
import Quantex.Scheme.MLDSA qualified as MLDSA
import Quantex.Scheme.MLKEM (MLKEM)
import Quantex.Scheme.MLKEM qualified as MLKEM
import Quantex.Scheme.SLHDSA (SLHDSA)
import Quantex.Scheme.SLHDSA qualified as SLHDSA
import Quantex.Scheme.XWing qualified as XWing

data Scheme
  = MLKEM MLKEM
  | MLDSA MLDSA
  | SLHDSA SLHDSA
  | XWing
  deriving stock (Eq, Show)

name :: Scheme -> String
name (MLKEM parameters) = MLKEM.name parameters
name (MLDSA parameters) = MLDSA.name parameters
name (SLHDSA parameters) = SLHDSA.name parameters
name XWing = XWing.name

fromName :: String -> Maybe Scheme
fromName text =
  MLKEM <$> MLKEM.fromName text
    <|> MLDSA <$> MLDSA.fromName text
    <|> SLHDSA <$> SLHDSA.fromName text
    <|> XWing <$ XWing.fromName text
