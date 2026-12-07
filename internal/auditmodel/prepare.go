package auditmodel

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"

	"llmapi-logger/internal/security"
)

// ObjectLookup returns existing ciphertext for any subset of the requested
// hashes. It must not return plaintext. Lookup failures abort preparation.
// The callback is invoked once per turn; implementations should batch reads.
type ObjectLookup func(contentHashes, binaryHashes [][]byte) ([]StoredContent, []StoredBinary, error)

// ObjectMetaLookup checks the trusted single-writer metadata cache for already
// stored objects without fetching ciphertext or plaintext. Entries matched by
// hash (keys are hex-encoded 32-byte hashes or raw 32-byte string keys) are
// verified against Kind, SemanticHash, and PlaintextLength and reused with
// Reused=true, skipping DB ciphertext fetch, AES decryption, decompression,
// and re-encryption.
type ObjectMetaLookup func(contentHashes, binaryHashes [][]byte) (map[string]StoredContentMeta, map[string]StoredBinaryMeta, error)

type plainContentCandidate struct {
	Object       ContentObject
	Canonical    []byte
	ExternalRefs []plainExternalReference
}

// Prepare canonicalizes, hashes, compresses, encrypts, and locally verifies a
// normalized turn. It returns no plaintext provider values.
func Prepare(turn Turn, cipher security.Cipher) (PreparedTurn, error) {
	return PrepareWithMetaLookup(turn, cipher, nil, nil)
}

// PrepareWithLookup reuses stored encoding only after authenticating and
// checking it against the current canonical plaintext. Compression/nonce are
// not identity. No cross-request plaintext cache or trust-only hit path exists.
func PrepareWithLookup(turn Turn, cipher security.Cipher, lookup ObjectLookup) (PreparedTurn, error) {
	return PrepareWithMetaLookup(turn, cipher, nil, lookup)
}

// PrepareWithMetaLookup prepares a normalized turn using an optional trusted
// single-writer metadata cache (metaLookup) before falling back to cipher
// verification lookup (fallbackLookup) for cache misses.
func PrepareWithMetaLookup(turn Turn, cipher security.Cipher, metaLookup ObjectMetaLookup, fallbackLookup ObjectLookup) (PreparedTurn, error) {
	if cipher == nil || turn.AuditID == "" || turn.Protocol == "" || turn.ParserName == "" || turn.RequestLayout == "" || turn.ResponseLayout == "" || turn.CreatedAtNS <= 0 {
		return PreparedTurn{}, ErrInvalidModel
	}
	accumulator := newBinaryAccumulator()
	accumulator.skipInlineFileData = turn.SkipInlineFileData
	accumulator.inlineDataParts = turn.InlineDataParts
	encoder := &contentEncoder{legacyGZIP: turn.UseLegacyGZIP}
	defer encoder.release()
	objects := make(map[string]plainContentCandidate, len(turn.RequestItems)+len(turn.ResponseItems)+2)
	defer func() {
		for _, value := range objects {
			clear(value.Canonical)
		}
	}()

	requestItems, requestRefs, err := prepareItems(accumulator, turn.RequestItems, objects)
	if err != nil {
		return PreparedTurn{}, err
	}
	responseItems, responseRefs, err := prepareItems(accumulator, turn.ResponseItems, objects)
	if err != nil {
		return PreparedTurn{}, err
	}

	requestEnvelope, requestEnvelopeObject, err := prepareEnvelope(accumulator, "request_envelope", turn.RequestEnvelope)
	if err != nil {
		return PreparedTurn{}, err
	}
	if err := addEnvelopeCandidate(objects, requestEnvelopeObject); err != nil {
		return PreparedTurn{}, err
	}
	responseEnvelope, responseEnvelopeObject, err := prepareEnvelope(accumulator, "response_envelope", turn.ResponseEnvelope)
	if err != nil {
		return PreparedTurn{}, err
	}
	if err := addEnvelopeCandidate(objects, responseEnvelopeObject); err != nil {
		return PreparedTurn{}, err
	}

	requestOriginal, err := accumulator.transform(turn.RequestOriginal)
	if err != nil {
		return PreparedTurn{}, err
	}
	responseOriginal, err := accumulator.transform(turn.ResponseOriginal)
	if err != nil {
		return PreparedTurn{}, err
	}

	requestRebuilt, err := AssembleForVerification(turn.RequestLayout, requestEnvelope, requestItems)
	if err != nil {
		return PreparedTurn{}, fmt.Errorf("%w: request: %v", ErrReconstruction, err)
	}
	responseRebuilt, err := AssembleForVerification(turn.ResponseLayout, responseEnvelope, responseItems)
	if err != nil {
		return PreparedTurn{}, fmt.Errorf("%w: response: %v", ErrReconstruction, err)
	}
	reqRebuiltSHA, reqRebuildHash, err := CanonicalDigests(requestRebuilt)
	if err != nil {
		return PreparedTurn{}, err
	}
	reqOrigSHA, err := CanonicalSHA256(requestOriginal.Value)
	if err != nil || !EqualHash(reqRebuiltSHA, reqOrigSHA) {
		return PreparedTurn{}, fmt.Errorf("%w: request canonical mismatch", ErrReconstruction)
	}
	respRebuiltSHA, respRebuildHash, err := CanonicalDigests(responseRebuilt)
	if err != nil {
		return PreparedTurn{}, err
	}
	respOrigSHA, err := CanonicalSHA256(responseOriginal.Value)
	if err != nil || !EqualHash(respRebuiltSHA, respOrigSHA) {
		return PreparedTurn{}, fmt.Errorf("%w: response canonical mismatch", ErrReconstruction)
	}

	objectValues, binaries, err := sealCandidates(cipher, encoder, objects, accumulator.objects, metaLookup, fallbackLookup)
	if err != nil {
		return PreparedTurn{}, err
	}

	return PreparedTurn{
		AuditID:                    turn.AuditID,
		Protocol:                   turn.Protocol,
		ParserName:                 turn.ParserName,
		RequestLayout:              turn.RequestLayout,
		ResponseLayout:             turn.ResponseLayout,
		RequestEnvelopeHash:        append([]byte(nil), requestEnvelopeObject.Object.Hash...),
		ResponseEnvelopeHash:       append([]byte(nil), responseEnvelopeObject.Object.Hash...),
		RequestRefs:                requestRefs,
		ResponseRefs:               responseRefs,
		RequestSequenceHash:        SequenceHash(requestRefs),
		ResponseSequenceHash:       SequenceHash(responseRefs),
		RequestReconstructionHash:  reqRebuildHash,
		ResponseReconstructionHash: respRebuildHash,
		PreviousResponseID:         turn.PreviousResponseID,
		ResponseID:                 turn.ResponseID,
		ConversationKeyHash:        ConversationKeyHash(turn.ConversationKey),
		ServerManagedContext:       turn.ServerManagedContext,
		CreatedAtNS:                turn.CreatedAtNS,
		Objects:                    objectValues,
		Binaries:                   binaries,
	}, nil
}

func prepareItems(accumulator *binaryAccumulator, items []Item, objects map[string]plainContentCandidate) ([]Item, []ObjectRef, error) {
	prepared := make([]Item, 0, len(items))
	refs := make([]ObjectRef, 0, len(items))
	for _, item := range items {
		if item.Slot == "" || item.Kind == "" {
			return nil, nil, ErrInvalidModel
		}
		transformed, err := accumulator.transform(item.Value)
		if err != nil {
			return nil, nil, err
		}
		wrapper := DecodedObject{SchemaVersion: SchemaVersion, Kind: item.Kind, Value: transformed.Value}
		canonical, err := CanonicalJSON(wrapper)
		if err != nil {
			return nil, nil, err
		}
		hash := ContentHash(canonical)
		semanticHash, err := SemanticHash(item.Kind, transformed.Value)
		if err != nil {
			clear(canonical)
			return nil, nil, err
		}
		key := hashHex(hash)
		candidate, exists := objects[key]
		if exists {
			object := candidate.Object
			if object.Kind != item.Kind || object.PlaintextLength != int64(len(canonical)) || !EqualHash(object.SemanticHash, semanticHash) || !bytes.Equal(candidate.Canonical, canonical) {
				clear(canonical)
				return nil, nil, ErrIntegrity
			}
			clear(canonical)
		} else {
			objects[key] = plainContentCandidate{
				Object:    ContentObject{Hash: hash, SemanticHash: semanticHash, Kind: item.Kind, PlaintextLength: int64(len(canonical)), BinaryRefs: cloneBinaryRefs(transformed.BinaryRefs)},
				Canonical: canonical, ExternalRefs: transformed.ExternalRefs,
			}
		}
		prepared = append(prepared, Item{Slot: item.Slot, Kind: item.Kind, Value: transformed.Value})
		refs = append(refs, ObjectRef{Slot: item.Slot, ObjectHash: append([]byte(nil), hash...), SemanticHash: append([]byte(nil), semanticHash...)})
	}
	return prepared, refs, nil
}

func prepareEnvelope(accumulator *binaryAccumulator, kind string, value any) (any, plainContentCandidate, error) {
	transformed, err := accumulator.transform(value)
	if err != nil {
		return nil, plainContentCandidate{}, err
	}
	wrapper := DecodedObject{SchemaVersion: SchemaVersion, Kind: kind, Value: transformed.Value}
	canonical, err := CanonicalJSON(wrapper)
	if err != nil {
		return nil, plainContentCandidate{}, err
	}
	hash := ContentHash(canonical)
	return transformed.Value, plainContentCandidate{
		Object:    ContentObject{Hash: hash, SemanticHash: append([]byte(nil), hash...), Kind: kind, PlaintextLength: int64(len(canonical)), BinaryRefs: cloneBinaryRefs(transformed.BinaryRefs)},
		Canonical: canonical, ExternalRefs: transformed.ExternalRefs,
	}, nil
}

func addEnvelopeCandidate(objects map[string]plainContentCandidate, candidate plainContentCandidate) error {
	key := hashHex(candidate.Object.Hash)
	if existing, ok := objects[key]; ok {
		defer clear(candidate.Canonical)
		if existing.Object.Kind != candidate.Object.Kind || existing.Object.PlaintextLength != candidate.Object.PlaintextLength || !EqualHash(existing.Object.SemanticHash, candidate.Object.SemanticHash) || !bytes.Equal(existing.Canonical, candidate.Canonical) {
			return ErrIntegrity
		}
		return nil
	}
	objects[key] = candidate
	return nil
}

func lookupContentMeta(m map[string]StoredContentMeta, hexKey string, rawHash []byte) (StoredContentMeta, bool) {
	if m == nil {
		return StoredContentMeta{}, false
	}
	if v, ok := m[hexKey]; ok {
		return v, true
	}
	if v, ok := m[string(rawHash)]; ok {
		return v, true
	}
	return StoredContentMeta{}, false
}

func lookupBinaryMeta(m map[string]StoredBinaryMeta, hexKey string, rawHash []byte) (StoredBinaryMeta, bool) {
	if m == nil {
		return StoredBinaryMeta{}, false
	}
	if v, ok := m[hexKey]; ok {
		return v, true
	}
	if v, ok := m[string(rawHash)]; ok {
		return v, true
	}
	return StoredBinaryMeta{}, false
}

func sealCandidates(cipher security.Cipher, encoder *contentEncoder, objects map[string]plainContentCandidate, binaryCandidates map[string]binaryCandidate, metaLookup ObjectMetaLookup, lookup ObjectLookup) ([]ContentObject, []BinaryObject, error) {
	objectKeys := make([]string, 0, len(objects))
	for key := range objects {
		objectKeys = append(objectKeys, key)
	}
	sort.Strings(objectKeys)
	binaryKeys := make([]string, 0, len(binaryCandidates))
	for key := range binaryCandidates {
		binaryKeys = append(binaryKeys, key)
	}
	sort.Strings(binaryKeys)

	var contentMeta map[string]StoredContentMeta
	var binaryMeta map[string]StoredBinaryMeta
	if metaLookup != nil {
		contentHashes := make([][]byte, 0, len(objectKeys))
		for _, key := range objectKeys {
			contentHashes = append(contentHashes, objects[key].Object.Hash)
		}
		binaryHashes := make([][]byte, 0, len(binaryKeys))
		for _, key := range binaryKeys {
			binaryHashes = append(binaryHashes, binaryCandidates[key].Hash)
		}
		var err error
		contentMeta, binaryMeta, err = metaLookup(contentHashes, binaryHashes)
		if err != nil {
			return nil, nil, err
		}
	}

	existingContent := make(map[string]StoredContent)
	existingBinary := make(map[string]StoredBinary)
	if lookup != nil {
		// Only fetch ciphertext from DB for objects that missed the metadata cache.
		contentHashes := make([][]byte, 0, len(objectKeys))
		for _, key := range objectKeys {
			if _, hit := lookupContentMeta(contentMeta, key, objects[key].Object.Hash); !hit {
				contentHashes = append(contentHashes, append([]byte(nil), objects[key].Object.Hash...))
			}
		}
		binaryHashes := make([][]byte, 0, len(binaryKeys))
		for _, key := range binaryKeys {
			if _, hit := lookupBinaryMeta(binaryMeta, key, binaryCandidates[key].Hash); !hit {
				binaryHashes = append(binaryHashes, append([]byte(nil), binaryCandidates[key].Hash...))
			}
		}
		if len(contentHashes) > 0 || len(binaryHashes) > 0 {
			content, binaries, err := lookup(contentHashes, binaryHashes)
			if err != nil {
				return nil, nil, err
			}
			for _, value := range content {
				key := hashHex(value.Hash)
				if _, ok := objects[key]; !ok {
					return nil, nil, ErrIntegrity
				}
				if _, duplicate := existingContent[key]; duplicate {
					return nil, nil, ErrIntegrity
				}
				existingContent[key] = value
			}
			for _, value := range binaries {
				key := hashHex(value.Hash)
				if _, ok := binaryCandidates[key]; !ok {
					return nil, nil, ErrIntegrity
				}
				if _, duplicate := existingBinary[key]; duplicate {
					return nil, nil, ErrIntegrity
				}
				existingBinary[key] = value
			}
		}
	}

	decoder := &contentDecoder{}
	result := make([]ContentObject, 0, len(objects))
	for _, key := range objectKeys {
		candidate := objects[key]
		object := candidate.Object
		if meta, ok := lookupContentMeta(contentMeta, key, object.Hash); ok {
			if meta.Kind != object.Kind || meta.PlaintextLength != object.PlaintextLength || meta.EncodedLength < 0 || !EqualHash(meta.SemanticHash, object.SemanticHash) {
				return nil, nil, ErrIntegrity
			}
			object.Compression = meta.Compression
			object.EncodedLength = meta.EncodedLength
			object.DataDigest = append([]byte(nil), meta.DataDigest...)
			object.Reused = true
		} else if stored, ok := existingContent[key]; ok {
			if stored.Kind != object.Kind || stored.PlaintextLength != object.PlaintextLength || stored.EncodedLength < 0 || !EqualHash(stored.SemanticHash, object.SemanticHash) {
				return nil, nil, ErrIntegrity
			}
			aad, err := security.AAD("content_object", key, stored.Kind, stored.Compression)
			if err != nil || verifyStoredEncoding(cipher, decoder, aad, stored.DataEnc, stored.Compression, stored.EncodedLength, candidate.Canonical) != nil {
				return nil, nil, ErrIntegrity
			}
			object.Compression = stored.Compression
			object.EncodedLength = stored.EncodedLength
			object.DataEnc = append([]byte(nil), stored.DataEnc...)
			object.DataDigest = sha256Bytes(object.DataEnc)
		} else {
			compression, encrypted, length, err := sealContentWithEncoder(cipher, encoder, object.Hash, object.Kind, candidate.Canonical)
			if err != nil {
				return nil, nil, err
			}
			object.Compression = compression
			object.EncodedLength = length
			object.DataEnc = encrypted
			object.DataDigest = sha256Bytes(encrypted)
		}
		if !object.Reused {
			external, err := sealExternalRefs(cipher, object.Hash, candidate.ExternalRefs)
			if err != nil {
				return nil, nil, err
			}
			object.ExternalRefs = external
		}
		result = append(result, object)
	}

	binaries := make([]BinaryObject, 0, len(binaryCandidates))
	for _, key := range binaryKeys {
		candidate := binaryCandidates[key]
		if meta, ok := lookupBinaryMeta(binaryMeta, key, candidate.Hash); ok {
			if meta.PlaintextLength != int64(len(candidate.Data)) || meta.EncodedLength < 0 || meta.MediaType != "application/octet-stream" {
				return nil, nil, ErrIntegrity
			}
			binaries = append(binaries, BinaryObject{
				Hash:            append([]byte(nil), candidate.Hash...),
				MediaType:       meta.MediaType,
				Compression:     meta.Compression,
				PlaintextLength: meta.PlaintextLength,
				EncodedLength:   meta.EncodedLength,
				DataDigest:      append([]byte(nil), meta.DataDigest...),
				Reused:          true,
			})
		} else if stored, ok := existingBinary[key]; ok {
			if stored.PlaintextLength != int64(len(candidate.Data)) || stored.EncodedLength < 0 || stored.MediaType != "application/octet-stream" {
				return nil, nil, ErrIntegrity
			}
			aad, err := security.AAD("binary_object", key, stored.Compression)
			if err != nil || verifyStoredEncoding(cipher, decoder, aad, stored.DataEnc, stored.Compression, stored.EncodedLength, candidate.Data) != nil {
				return nil, nil, ErrIntegrity
			}
			encCopy := append([]byte(nil), stored.DataEnc...)
			binaries = append(binaries, BinaryObject{
				Hash:            append([]byte(nil), stored.Hash...),
				MediaType:       stored.MediaType,
				Compression:     stored.Compression,
				PlaintextLength: stored.PlaintextLength,
				EncodedLength:   stored.EncodedLength,
				DataEnc:         encCopy,
				DataDigest:      sha256Bytes(encCopy),
			})
		} else {
			sealed, err := sealBinaryWithEncoder(cipher, encoder, candidate)
			if err != nil {
				return nil, nil, err
			}
			sealed.DataDigest = sha256Bytes(sealed.DataEnc)
			binaries = append(binaries, sealed)
		}
	}
	return result, binaries, nil
}

func sealExternalRefs(cipher security.Cipher, objectHash []byte, values []plainExternalReference) ([]ExternalReference, error) {
	result := make([]ExternalReference, 0, len(values))
	for _, value := range values {
		aad, err := security.AAD("external_ref", hashHex(objectHash), value.JSONPointer, value.Kind)
		if err != nil {
			return nil, err
		}
		encrypted, err := cipher.Encrypt(aad, []byte(value.Value))
		if err != nil {
			return nil, err
		}
		result = append(result, ExternalReference{
			JSONPointer: value.JSONPointer,
			Kind:        value.Kind,
			ValueHash:   ExternalValueHash(value.Kind, value.Value),
			ValueEnc:    encrypted,
		})
	}
	return result, nil
}

// OpenExternalReference authenticates one stored content_external_refs value
// under the AAD sealExternalRefs used and checks it against valueHash. Nothing
// but the cold archive reads these values back.
func OpenExternalReference(cipher security.Cipher, objectHash []byte, jsonPointer, kind string, valueHash, valueEnc []byte) (string, error) {
	aad, err := security.AAD("external_ref", hashHex(objectHash), jsonPointer, kind)
	if err != nil {
		return "", ErrIntegrity
	}
	plaintext, err := cipher.Decrypt(aad, valueEnc)
	if err != nil {
		return "", ErrIntegrity
	}
	value := string(plaintext)
	clear(plaintext)
	if !EqualHash(ExternalValueHash(kind, value), valueHash) {
		return "", ErrIntegrity
	}
	return value, nil
}

// SemanticHash ignores provider occurrence fields used only for parent-turn
// inference. Exact content addressing always continues to use ContentHash.
// Streams canonical JSON directly into a pooled buffer skipping volatile keys
// inline without cloning any maps or slices, producing a digest bit-for-bit
// identical to projecting and marshaling {"kind": kind, "value": projected}.
func SemanticHash(kind string, value any) ([]byte, error) {
	if kind == "" {
		return nil, ErrInvalidModel
	}
	bp := getCanonBuf()
	buf := *bp
	buf = append(buf, `{"kind":`...)
	buf = appendJSONString(buf, kind)
	buf = append(buf, `,"value":`...)
	var err error
	buf, err = appendCanonicalJSON(buf, value, true)
	if err != nil {
		*bp = buf
		putCanonBuf(bp)
		return nil, fmt.Errorf("auditmodel: canonical JSON: %w", err)
	}
	buf = append(buf, '}')
	hash := ContentHash(buf)
	*bp = buf
	putCanonBuf(bp)
	return hash, nil
}

func cloneBinaryRefs(values []BinaryReference) []BinaryReference {
	if len(values) == 0 {
		return nil
	}
	result := make([]BinaryReference, len(values))
	for index, value := range values {
		result[index] = value
		result[index].BinaryHash = append([]byte(nil), value.BinaryHash...)
	}
	return result
}

func sha256Bytes(value []byte) []byte {
	digest := sha256.Sum256(value)
	return digest[:]
}

var _ = json.Number("")
