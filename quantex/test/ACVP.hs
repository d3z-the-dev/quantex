{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedStrings #-}

module ACVP (
  KeyGenGroup (..),
  KeyGenCase (..),
  EncapDecapGroup (..),
  KeyFormat (..),
  EncapsCase (..),
  DecapsCase (..),
  KeyCheckCase (..),
  SigKeyGenGroup (..),
  SigKeyGenCase (..),
  Input (..),
  SigGenGroup (..),
  SigGenCase (..),
  SigVerGroup (..),
  SigVerCase (..),
  sigGenSet,
  sigVerSet,
  hex,
  keyGenGroups,
  encapDecapGroups,
  sigKeyGenGroups,
  sigGenGroups,
  sigVerGroups,
) where

import Control.Applicative ((<|>))
import Data.Aeson (
  FromJSON (parseJSON),
  Object,
  eitherDecodeFileStrict',
  withObject,
  (.:),
  (.:?),
 )
import Data.Aeson.Key (Key)
import Data.Aeson.Types (Parser, Value, explicitParseField, listParser)
import Data.ByteString (ByteString)
import Data.ByteString qualified as ByteString
import Data.Maybe (fromMaybe)
import Errors qualified
import Hex qualified
import Keys qualified
import Labels qualified
import Quantex.Sign.Prehash (PrehashAlgorithm (..))
import Values qualified

newtype Vectors g = Vectors [g]

data KeyGenGroup = KeyGenGroup
  { keyGenSet :: String
  , keyGenCases :: [KeyGenCase]
  }

data KeyGenCase = KeyGenCase
  { keyGenId :: Int
  , keyGenD :: ByteString
  , keyGenZ :: ByteString
  , keyGenEk :: ByteString
  , keyGenDk :: ByteString
  }

-- A FIPS 203-tr1 group names the format of its decapsulation keys. Earlier groups
-- have the expanded dk only.
data KeyFormat = Expanded | Seeded
  deriving stock (Eq, Show)

data EncapDecapGroup
  = EncapsGroup String [EncapsCase]
  | DecapsGroup String KeyFormat [DecapsCase]
  | EncapsKeyCheckGroup String [KeyCheckCase]
  | DecapsKeyCheckGroup String [KeyCheckCase]
  | UnsupportedGroup String

data EncapsCase = EncapsCase
  { encapsId :: Int
  , encapsEk :: ByteString
  , encapsDk :: ByteString
  , encapsM :: ByteString
  , encapsC :: ByteString
  , encapsK :: ByteString
  }

data DecapsCase = DecapsCase
  { decapsId :: Int
  , decapsDk :: ByteString
  , decapsSeed :: Maybe ByteString
  , decapsC :: ByteString
  , decapsK :: ByteString
  }

data KeyCheckCase = KeyCheckCase
  { keyCheckId :: Int
  , keyCheckEk :: ByteString
  , keyCheckDk :: ByteString
  , keyCheckPassed :: Bool
  }

data SigKeyGenGroup = SigKeyGenGroup
  { sigKeyGenSet :: String
  , sigKeyGenCases :: [SigKeyGenCase]
  }

data SigKeyGenCase = SigKeyGenCase
  { sigKeyGenId :: Int
  , sigKeyGenSeed :: ByteString
  , sigKeyGenPk :: ByteString
  , sigKeyGenSk :: ByteString
  }

-- An internal-interface group signs M', or mu when the group sets externalMu.
data Input = Formatted | Precomputed

data SigGenGroup
  = SigGenGroup String Bool [SigGenCase]
  | PrehashSigGenGroup String Bool [SigGenCase]
  | InternalSigGenGroup String Bool Input [SigGenCase]
  | UnsupportedSigGenGroup String

sigGenSet :: SigGenGroup -> String
sigGenSet (SigGenGroup set _ _) = set
sigGenSet (PrehashSigGenGroup set _ _) = set
sigGenSet (InternalSigGenGroup set _ _ _) = set
sigGenSet (UnsupportedSigGenGroup label) = label

data SigGenCase = SigGenCase
  { sigGenId :: Int
  , sigGenMessage :: ByteString
  , sigGenRnd :: Maybe ByteString
  , sigGenSk :: ByteString
  , sigGenSeed :: Maybe ByteString
  , sigGenPk :: Maybe ByteString
  , sigGenMu :: Maybe ByteString
  , sigGenContext :: ByteString
  , sigGenSignature :: ByteString
  , sigGenHashAlg :: Maybe PrehashAlgorithm
  }

data SigVerGroup
  = SigVerGroup String [SigVerCase]
  | PrehashSigVerGroup String [SigVerCase]
  | InternalSigVerGroup String Input [SigVerCase]
  | UnsupportedSigVerGroup String

sigVerSet :: SigVerGroup -> String
sigVerSet (SigVerGroup set _) = set
sigVerSet (PrehashSigVerGroup set _) = set
sigVerSet (InternalSigVerGroup set _ _) = set
sigVerSet (UnsupportedSigVerGroup label) = label

data SigVerCase = SigVerCase
  { sigVerId :: Int
  , sigVerPk :: ByteString
  , sigVerMessage :: ByteString
  , sigVerMu :: Maybe ByteString
  , sigVerContext :: ByteString
  , sigVerSignature :: ByteString
  , sigVerPassed :: Bool
  , sigVerHashAlg :: Maybe PrehashAlgorithm
  }

hex :: Object -> Key -> Parser ByteString
hex object key = do
  text <- object .: key
  maybe (fail (Errors.hexField <> show key)) pure (Hex.decode text)

hexOptional :: Object -> Key -> Parser (Maybe ByteString)
hexOptional object key = do
  text <- object .:? key
  traverse (maybe (fail (Errors.hexField <> show key)) pure . Hex.decode) text

instance FromJSON g => FromJSON (Vectors g) where
  parseJSON = withObject Labels.vectors $ \object ->
    Vectors <$> object .: Keys.testGroups

instance FromJSON KeyGenGroup where
  parseJSON = withObject Labels.keyGenGroup $ \object ->
    KeyGenGroup
      <$> object .: Keys.parameterSet
      <*> object .: Keys.tests

instance FromJSON KeyGenCase where
  parseJSON = withObject Labels.keyGenCase $ \object ->
    KeyGenCase
      <$> object .: Keys.tcId
      <*> hex object Keys.d
      <*> hex object Keys.z
      <*> hex object Keys.ek
      <*> hex object Keys.dk

instance FromJSON EncapDecapGroup where
  parseJSON = withObject Labels.encapDecapGroup $ \object -> do
    function <- object .: Keys.function
    set <- object .: Keys.parameterSet
    format <- keyFormat object
    case function :: String of
      f
        | f == Values.encapsulation ->
            EncapsGroup set <$> explicitParseField (listParser parseEncaps) object Keys.tests
        | f == Values.decapsulation ->
            DecapsGroup set format <$> explicitParseField (listParser parseDecaps) object Keys.tests
        | f == Values.encapsulationKeyCheck ->
            EncapsKeyCheckGroup set <$> explicitParseField (listParser parseKeyCheck) object Keys.tests
        | f == Values.decapsulationKeyCheck ->
            DecapsKeyCheckGroup set <$> explicitParseField (listParser parseKeyCheck) object Keys.tests
        | otherwise -> pure (UnsupportedGroup function)

keyFormat :: Object -> Parser KeyFormat
keyFormat object = do
  format <- object .:? Keys.keyFormat
  pure (if format == Just Values.seedFormat then Seeded else Expanded)

parseEncaps :: Value -> Parser EncapsCase
parseEncaps = withObject Labels.encapsCase $ \object ->
  EncapsCase
    <$> object .: Keys.tcId
    <*> hex object Keys.ek
    <*> hex object Keys.dk
    <*> hex object Keys.m
    <*> hex object Keys.c
    <*> hex object Keys.k

parseDecaps :: Value -> Parser DecapsCase
parseDecaps = withObject Labels.decapsCase $ \object ->
  DecapsCase
    <$> object .: Keys.tcId
    <*> hex object Keys.dk
    <*> seedOf object
    <*> hex object Keys.c
    <*> hex object Keys.k

seedOf :: Object -> Parser (Maybe ByteString)
seedOf object = do
  d <- hexOptional object Keys.d
  z <- hexOptional object Keys.z
  pure ((<>) <$> d <*> z)

parseKeyCheck :: Value -> Parser KeyCheckCase
parseKeyCheck = withObject Labels.keyCheckCase $ \object ->
  KeyCheckCase
    <$> object .: Keys.tcId
    <*> hex object Keys.ek
    <*> hex object Keys.dk
    <*> object .: Keys.testPassed

instance FromJSON SigKeyGenGroup where
  parseJSON = withObject Labels.sigKeyGenGroup $ \object ->
    SigKeyGenGroup
      <$> object .: Keys.parameterSet
      <*> object .: Keys.tests

instance FromJSON SigKeyGenCase where
  parseJSON = withObject Labels.sigKeyGenCase $ \object ->
    SigKeyGenCase
      <$> object .: Keys.tcId
      <*> (hex object Keys.seed <|> segmented object)
      <*> hex object Keys.pk
      <*> hex object Keys.sk

segmented :: Object -> Parser ByteString
segmented object = do
  skSeed <- hex object Keys.skSeed
  skPrf <- hex object Keys.skPrf
  pkSeed <- hex object Keys.pkSeed
  pure (skSeed <> skPrf <> pkSeed)

-- ACVP-Server v1.1.0.43 moved @hashAlg@ from the group to the test case. A
-- group-level value is the default for the cases that have none.
data Interface
  = Pure
  | Prehashed (Maybe PrehashAlgorithm)
  | Internal Input
  | Unsupported String

classify :: Object -> Parser Interface
classify object = do
  interface <- object .: Keys.signatureInterface
  prehash <- object .: Keys.preHash
  case (interface :: String, prehash :: String) of
    (i, p)
      | i == Values.external && p == Values.pureMode -> pure Pure
      | i == Values.external && p == Values.prehashMode -> do
          name <- object .:? Keys.hashAlg
          pure $ case name of
            Nothing -> Prehashed Nothing
            Just n -> maybe (Unsupported (labelled i p n)) (Prehashed . Just) (prehashFromName n)
      | i == Values.internal -> do
          external <- object .:? Keys.externalMu
          pure (Internal (if external == Just True then Precomputed else Formatted))
      | otherwise -> pure (Unsupported (interface <> "/" <> prehash))
  where
    labelled i p name = i <> "/" <> p <> "/" <> name

hashAlgorithm :: Maybe PrehashAlgorithm -> Object -> Parser (Maybe PrehashAlgorithm)
hashAlgorithm fallback object = do
  name <- object .:? Keys.hashAlg
  pure ((name >>= prehashFromName) <|> fallback)

prehashFromName :: String -> Maybe PrehashAlgorithm
prehashFromName name
  | name == Values.sha2_224 = Just SHA2_224
  | name == Values.sha2_256 = Just SHA2_256
  | name == Values.sha2_384 = Just SHA2_384
  | name == Values.sha2_512 = Just SHA2_512
  | name == Values.sha2_512_224 = Just SHA2_512_224
  | name == Values.sha2_512_256 = Just SHA2_512_256
  | name == Values.sha3_224 = Just SHA3_224
  | name == Values.sha3_256 = Just SHA3_256
  | name == Values.sha3_384 = Just SHA3_384
  | name == Values.sha3_512 = Just SHA3_512
  | name == Values.shake_128 = Just SHAKE_128
  | name == Values.shake_256 = Just SHAKE_256
  | otherwise = Nothing

instance FromJSON SigGenGroup where
  parseJSON = withObject Labels.sigGenGroup $ \object -> do
    format <- keyFormat object
    classify object >>= \case
      Unsupported label -> pure (UnsupportedSigGenGroup label)
      Pure ->
        SigGenGroup
          <$> object .: Keys.parameterSet
          <*> object .: Keys.deterministic
          <*> explicitParseField (listParser (parseSigGen format Nothing)) object Keys.tests
      Prehashed fallback ->
        PrehashSigGenGroup
          <$> object .: Keys.parameterSet
          <*> object .: Keys.deterministic
          <*> explicitParseField (listParser (parseSigGen format fallback)) object Keys.tests
      Internal input ->
        InternalSigGenGroup
          <$> object .: Keys.parameterSet
          <*> object .: Keys.deterministic
          <*> pure input
          <*> explicitParseField (listParser (parseSigGen format Nothing)) object Keys.tests

parseSigGen :: KeyFormat -> Maybe PrehashAlgorithm -> Value -> Parser SigGenCase
parseSigGen format fallback = withObject Labels.sigGenCase $ \object ->
  SigGenCase
    <$> object .: Keys.tcId
    <*> messageOf object
    <*> randomness object
    <*> hex object Keys.sk
    <*> (if format == Seeded then Just <$> hex object Keys.seed else pure Nothing)
    <*> hexOptional object Keys.pk
    <*> hexOptional object Keys.mu
    <*> contextOf object
    <*> hex object Keys.signature
    <*> hashAlgorithm fallback object

-- An internal-interface case has no context, because M' is given whole. An
-- external-mu case has mu in place of the message.
contextOf :: Object -> Parser ByteString
contextOf object = fromMaybe ByteString.empty <$> hexOptional object Keys.context

messageOf :: Object -> Parser ByteString
messageOf object = fromMaybe ByteString.empty <$> hexOptional object Keys.message

randomness :: Object -> Parser (Maybe ByteString)
randomness object = do
  rnd <- hexOptional object Keys.rnd
  extra <- hexOptional object Keys.additionalRandomness
  pure (rnd <|> extra)

instance FromJSON SigVerGroup where
  parseJSON = withObject Labels.sigVerGroup $ \object ->
    classify object >>= \case
      Unsupported label -> pure (UnsupportedSigVerGroup label)
      Pure ->
        SigVerGroup
          <$> object .: Keys.parameterSet
          <*> explicitParseField (listParser (parseSigVer Nothing)) object Keys.tests
      Prehashed fallback ->
        PrehashSigVerGroup
          <$> object .: Keys.parameterSet
          <*> explicitParseField (listParser (parseSigVer fallback)) object Keys.tests
      Internal input ->
        InternalSigVerGroup
          <$> object .: Keys.parameterSet
          <*> pure input
          <*> explicitParseField (listParser (parseSigVer Nothing)) object Keys.tests

parseSigVer :: Maybe PrehashAlgorithm -> Value -> Parser SigVerCase
parseSigVer fallback = withObject Labels.sigVerCase $ \object ->
  SigVerCase
    <$> object .: Keys.tcId
    <*> hex object Keys.pk
    <*> messageOf object
    <*> hexOptional object Keys.mu
    <*> contextOf object
    <*> hex object Keys.signature
    <*> object .: Keys.testPassed
    <*> hashAlgorithm fallback object

load :: FromJSON g => FilePath -> IO [g]
load path = do
  parsed <- eitherDecodeFileStrict' path
  either (fail . Errors.parse path) (\(Vectors groups) -> pure groups) parsed

keyGenGroups :: FilePath -> IO [KeyGenGroup]
keyGenGroups = load

encapDecapGroups :: FilePath -> IO [EncapDecapGroup]
encapDecapGroups = load

sigKeyGenGroups :: FilePath -> IO [SigKeyGenGroup]
sigKeyGenGroups = load

sigGenGroups :: FilePath -> IO [SigGenGroup]
sigGenGroups = load

sigVerGroups :: FilePath -> IO [SigVerGroup]
sigVerGroups = load
