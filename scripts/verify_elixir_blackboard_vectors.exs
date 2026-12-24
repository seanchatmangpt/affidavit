#!/usr/bin/env elixir

defmodule Affidavit.ElixirBlackboardVectorVerifier do
  @moduledoc """
  Zero-dependency Elixir 3-repo vector parity runner for the canonical 64-byte
  `AOSL` Arrow Blackboard contract (`affidavit.arrow_blackboard.aosl.v1`).

  Loads:
    * `ash_pplan/lib/ash_pplan/arrow_blackboard.ex` (`AshPPlan.ArrowBlackboard`)
    * `ash_a2a/lib/ash_a2a/arrow_blackboard.ex` (`AshA2A.ArrowBlackboard`)
    * `smalt/lib/smalt/arrow_blackboard.ex` (`Smalt.ArrowBlackboard`)

  Verifies exact 10/10 byte-for-byte parity (2 positive encode+decode + 8 `0xEB10`
  negative refusal vectors) against `fixtures/arrow_blackboard_vectors.json`.
  Standing: `PARTIAL_ALIVE`, `ga_eligible: false`.
  """

  @expected_schema "affidavit.arrow_blackboard.aosl.v1"
  @expected_standing "PARTIAL_ALIVE"
  @expected_refusal 0xEB10
  @expected_header_bytes 64
  @expected_alignment_bytes 64
  @expected_magic "AOSL"
  @expected_flags 1
  @expected_reserved <<0::256>>
  @expected_companion_sizes %{
    aoq1_v4_header: 192,
    pccf_v2: 768,
    aod2_footer: 4800
  }

  # Minimal pure-Elixir JSON parser (stdlib only; avoids Jason and works across
  # all Elixir versions).
  defmodule MiniJson do
    @moduledoc false

    def parse!(input) when is_binary(input) do
      case parse_value(skip_ws(input)) do
        {:ok, value, rest} ->
          case skip_ws(rest) do
            "" -> value
            trailing -> raise "unexpected trailing JSON content: #{inspect(String.slice(trailing, 0, 32))}"
          end

        {:error, reason} ->
          raise "JSON parse error: #{reason}"
      end
    end

    defp parse_value(<<"\"", rest::binary>>), do: parse_string(rest, [])
    defp parse_value(<<"{", rest::binary>>), do: parse_object(skip_ws(rest), %{})
    defp parse_value(<<"[", rest::binary>>), do: parse_array(skip_ws(rest), [])
    defp parse_value(<<"true", rest::binary>>), do: {:ok, true, rest}
    defp parse_value(<<"false", rest::binary>>), do: {:ok, false, rest}
    defp parse_value(<<"null", rest::binary>>), do: {:ok, nil, rest}

    defp parse_value(<<ch, _::binary>> = bin) when ch == ?- or (ch >= ?0 and ch <= ?9) do
      parse_number(bin)
    end

    defp parse_value(other) do
      {:error, "unexpected token at #{inspect(String.slice(other, 0, 24))}"}
    end

    defp parse_object(<<"}", rest::binary>>, acc), do: {:ok, acc, rest}

    defp parse_object(<<"\"", rest::binary>>, acc) do
      with {:ok, key, rest1} <- parse_string(rest, []),
           <<":", rest2::binary>> <- skip_ws(rest1),
           {:ok, val, rest3} <- parse_value(skip_ws(rest2)) do
        next_acc = Map.put(acc, key, val)

        case skip_ws(rest3) do
          <<",", rest4::binary>> -> parse_object(skip_ws(rest4), next_acc)
          <<"}", rest4::binary>> -> {:ok, next_acc, rest4}
          other -> {:error, "expected ',' or '}' in object, got #{inspect(String.slice(other, 0, 24))}"}
        end
      else
        {:error, _} = err -> err
        other -> {:error, "expected ':' after object key, got #{inspect(String.slice(other, 0, 24))}"}
      end
    end

    defp parse_object(other, _acc) do
      {:error, "expected object key or '}', got #{inspect(String.slice(other, 0, 24))}"}
    end

    defp parse_array(<<"]", rest::binary>>, acc), do: {:ok, Enum.reverse(acc), rest}

    defp parse_array(bin, acc) do
      with {:ok, val, rest1} <- parse_value(bin) do
        next_acc = [val | acc]

        case skip_ws(rest1) do
          <<",", rest2::binary>> -> parse_array(skip_ws(rest2), next_acc)
          <<"]", rest2::binary>> -> {:ok, Enum.reverse(next_acc), rest2}
          other -> {:error, "expected ',' or ']' in array, got #{inspect(String.slice(other, 0, 24))}"}
        end
      end
    end

    defp parse_string(<<"\"", rest::binary>>, acc) do
      {:ok, IO.iodata_to_binary(Enum.reverse(acc)), rest}
    end

    defp parse_string(<<"\\", esc, rest::binary>>, acc) do
      case esc do
        ?" -> parse_string(rest, ["\"" | acc])
        ?\\ -> parse_string(rest, ["\\" | acc])
        ?/ -> parse_string(rest, ["/" | acc])
        ?b -> parse_string(rest, ["\b" | acc])
        ?f -> parse_string(rest, ["\f" | acc])
        ?n -> parse_string(rest, ["\n" | acc])
        ?r -> parse_string(rest, ["\r" | acc])
        ?t -> parse_string(rest, ["\t" | acc])
        ?u ->
          case rest do
            <<hex::binary-size(4), tail::binary>> ->
              codepoint = String.to_integer(hex, 16)
              parse_string(tail, [<<codepoint::utf8>> | acc])

            _ ->
              {:error, "invalid \\u escape"}
          end

        other ->
          {:error, "invalid string escape \\#{<<other>>}"}
      end
    end

    defp parse_string(<<ch::utf8, rest::binary>>, acc) when ch >= 0x20 do
      parse_string(rest, [<<ch::utf8>> | acc])
    end

    defp parse_string(_other, _acc), do: {:error, "unterminated or invalid string"}

    defp parse_number(bin) do
      case Regex.run(~r/\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/, bin) do
        [num_str] ->
          rest = binary_part(bin, byte_size(num_str), byte_size(bin) - byte_size(num_str))

          val =
            if String.contains?(num_str, [".", "e", "E"]) do
              String.to_float(num_str)
            else
              String.to_integer(num_str)
            end

          {:ok, val, rest}

        _ ->
          {:error, "invalid number at #{inspect(String.slice(bin, 0, 24))}"}
      end
    end

    defp skip_ws(<<ch, rest::binary>>) when ch in [?\s, ?\t, ?\n, ?\r], do: skip_ws(rest)
    defp skip_ws(bin), do: bin
  end

  def run(argv) do
    {opts, _args, invalid} =
      OptionParser.parse(argv,
        strict: [vectors: :string, fleet_root: :string]
      )

    if invalid != [] do
      fail!("unknown CLI options: #{inspect(invalid)}")
    end

    affidavit_root = Path.expand("..", __DIR__)
    fleet_root = Keyword.get(opts, :fleet_root) || System.get_env("FLEET_ROOT") || Path.expand("..", affidavit_root)

    vectors_path =
      Keyword.get(opts, :vectors) ||
        System.get_env("AOSL_VECTORS_PATH") ||
        Path.join([affidavit_root, "fixtures", "arrow_blackboard_vectors.json"])

    unless File.regular?(vectors_path) do
      fail!("vectors file not found: #{vectors_path}")
    end

    adapters = [
      {:ash_pplan, AshPPlan.ArrowBlackboard, Path.join([fleet_root, "ash_pplan", "lib", "ash_pplan", "arrow_blackboard.ex"])},
      {:ash_a2a, AshA2A.ArrowBlackboard, Path.join([fleet_root, "ash_a2a", "lib", "ash_a2a", "arrow_blackboard.ex"])},
      {:smalt, Smalt.ArrowBlackboard, Path.join([fleet_root, "smalt", "lib", "smalt", "arrow_blackboard.ex"])}
    ]

    for {repo, _mod, path} <- adapters do
      unless File.regular?(path) do
        fail!("missing #{repo} adapter file: #{path}")
      end

      Code.require_file(path)
    end

    fixture = vectors_path |> File.read!() |> MiniJson.parse!()
    verify_fixture_metadata!(fixture)
    verify_adapter_metadata!()

    vectors = Map.fetch!(fixture, "vectors")
    results = Enum.map(vectors, &verify_vector/1)

    pos_count = Enum.count(results, &(&1.expected == "OK"))
    neg_count = Enum.count(results, &(&1.expected == "0xEB10"))
    total = length(results)

    IO.puts("PASS: #{total}/#{total} AOSL vectors verified across 3 Elixir adapters (ash_pplan, ash_a2a, smalt)")
    IO.puts("  positive (encode+decode+cross-repo parity): #{pos_count}/2")
    IO.puts("  negative (0xEB10 refusal parity):           #{neg_count}/8")
    IO.puts("  standing=#{@expected_standing} ga_eligible=false companion_frames=192/768/4800")
    :ok
  end

  defp verify_fixture_metadata!(fixture) do
    assert_eq!(fixture["schema"], @expected_schema, "fixture schema")
    assert_eq!(fixture["standing"], @expected_standing, "fixture standing")
    assert_eq!(fixture["ga_eligible"], false, "fixture ga_eligible")
    assert_eq!(fixture["header_bytes"], @expected_header_bytes, "fixture header_bytes")
    assert_eq!(fixture["alignment_bytes"], @expected_alignment_bytes, "fixture alignment_bytes")
    assert_eq!(fixture["magic_ascii"], @expected_magic, "fixture magic_ascii")
    assert_eq!(fixture["flag_arrow_slab"], @expected_flags, "fixture flag_arrow_slab")
    assert_eq!(fixture["refusal_code"], "0xEB10", "fixture refusal_code")
    assert_eq!(fixture["refusal_code_u16"], @expected_refusal, "fixture refusal_code_u16")

    comp = fixture["companion_frame_sizes"]
    assert_eq!(comp["aoq1_v4_header"], @expected_companion_sizes.aoq1_v4_header, "fixture aoq1_v4_header")
    assert_eq!(comp["pccf_v2"], @expected_companion_sizes.pccf_v2, "fixture pccf_v2")
    assert_eq!(comp["aod2_footer"], @expected_companion_sizes.aod2_footer, "fixture aod2_footer")

    vectors = fixture["vectors"]
    unless is_list(vectors) and length(vectors) == 10 do
      fail!("expected exactly 10 vectors in fixture, got #{inspect(is_list(vectors) && length(vectors))}")
    end

    pos_count = Enum.count(vectors, &(&1["expected"] == "OK"))
    neg_count = Enum.count(vectors, &(&1["expected"] == "0xEB10"))

    unless pos_count == 2 and neg_count == 8 do
      fail!("expected 2 OK and 8 0xEB10 vectors, got OK=#{pos_count} 0xEB10=#{neg_count}")
    end
  end

  defp verify_adapter_metadata! do
    # AshPPlan.ArrowBlackboard
    assert_eq!(AshPPlan.ArrowBlackboard.header_bytes(), 64, "ash_pplan header_bytes")
    assert_eq!(AshPPlan.ArrowBlackboard.magic(), @expected_magic, "ash_pplan magic")
    assert_eq!(AshPPlan.ArrowBlackboard.flag_arrow_slab(), 1, "ash_pplan flag_arrow_slab")
    assert_eq!(AshPPlan.ArrowBlackboard.alignment_bytes(), 64, "ash_pplan alignment_bytes")
    assert_eq!(AshPPlan.ArrowBlackboard.refusal_code(), @expected_refusal, "ash_pplan refusal_code")

    assert_eq!(
      AshPPlan.ArrowBlackboard.companion_frame_sizes(),
      %{aoq1_v4_header_bytes: 192, pccf_v2_bytes: 768, aod2_footer_bytes: 4800},
      "ash_pplan companion_frame_sizes"
    )

    # AshA2A.ArrowBlackboard
    assert_eq!(AshA2A.ArrowBlackboard.header_size(), 64, "ash_a2a header_size")
    assert_eq!(AshA2A.ArrowBlackboard.magic(), @expected_magic, "ash_a2a magic")
    assert_eq!(AshA2A.ArrowBlackboard.flag_arrow_slab(), 1, "ash_a2a flag_arrow_slab")
    assert_eq!(AshA2A.ArrowBlackboard.alignment_bytes(), 64, "ash_a2a alignment_bytes")
    assert_eq!(AshA2A.ArrowBlackboard.refusal_code(), @expected_refusal, "ash_a2a refusal_code")
    assert_eq!(AshA2A.ArrowBlackboard.companion_frame_sizes(), @expected_companion_sizes, "ash_a2a companion_frame_sizes")
    assert_eq!(AshA2A.ArrowBlackboard.standing_metadata()[:ga_eligible], false, "ash_a2a ga_eligible")
    assert_eq!(AshA2A.ArrowBlackboard.standing_metadata()[:standing], :partial_alive, "ash_a2a standing")

    # Smalt.ArrowBlackboard
    assert_eq!(Smalt.ArrowBlackboard.header_bytes(), 64, "smalt header_bytes")
    assert_eq!(Smalt.ArrowBlackboard.magic(), @expected_magic, "smalt magic")
    assert_eq!(Smalt.ArrowBlackboard.flag_arrow_slab(), 1, "smalt flag_arrow_slab")
    assert_eq!(Smalt.ArrowBlackboard.alignment_bytes(), 64, "smalt alignment_bytes")
    assert_eq!(Smalt.ArrowBlackboard.refusal_code(), @expected_refusal, "smalt refusal_code")
    assert_eq!(Smalt.ArrowBlackboard.companion_frame_sizes(), @expected_companion_sizes, "smalt companion_frame_sizes")
    assert_eq!(Smalt.ArrowBlackboard.ga_eligible?(), false, "smalt ga_eligible?")
    assert_eq!(Smalt.ArrowBlackboard.standing(), :PARTIAL_ALIVE, "smalt standing")
  end

  defp verify_vector(vec) do
    id = Map.fetch!(vec, "id")
    expected = Map.fetch!(vec, "expected")
    magic = Map.fetch!(vec, "magic")
    flags = Map.fetch!(vec, "flags")
    offset_bytes = Map.fetch!(vec, "offset_bytes")
    payload_len = Map.fetch!(vec, "payload_len")
    alignment_bytes = Map.fetch!(vec, "alignment_bytes")
    reserved = decode_hex!(Map.fetch!(vec, "reserved_hex"), 32, "#{id}.reserved_hex")
    expected_wire = decode_hex!(Map.fetch!(vec, "header_hex"), 64, "#{id}.header_hex")

    fields = %{
      magic: magic,
      flags: flags,
      offset_bytes: offset_bytes,
      payload_len: payload_len,
      alignment_bytes: alignment_bytes,
      reserved: reserved
    }

    case expected do
      "OK" ->
        verify_positive_vector!(id, fields, expected_wire)

      "0xEB10" ->
        verify_negative_vector!(id, fields, expected_wire)

      other ->
        fail!("unexpected vector expectation #{inspect(other)} for #{id}")
    end

    %{id: id, expected: expected}
  end

  defp verify_positive_vector!(id, fields, expected_wire) do
    offset_bytes = fields.offset_bytes
    payload_len = fields.payload_len

    # 1. ash_pplan encode + decode + validate + new
    wire_pplan =
      case AshPPlan.ArrowBlackboard.encode(fields) do
        {:ok, bin} -> bin
        other -> fail!("[#{id}] ash_pplan encode failed: #{inspect(other)}")
      end

    assert_eq!(byte_size(wire_pplan), 64, "[#{id}] ash_pplan wire byte_size")
    assert_eq!(wire_pplan, expected_wire, "[#{id}] ash_pplan encode wire parity")

    {:ok, new_pplan} = AshPPlan.ArrowBlackboard.new(offset_bytes, payload_len)
    assert_eq!(AshPPlan.ArrowBlackboard.encode(new_pplan), {:ok, expected_wire}, "[#{id}] ash_pplan new->encode")

    dec_pplan =
      case AshPPlan.ArrowBlackboard.decode(expected_wire) do
        {:ok, hdr} -> hdr
        other -> fail!("[#{id}] ash_pplan decode failed: #{inspect(other)}")
      end

    assert_eq!(dec_pplan.magic, @expected_magic, "[#{id}] ash_pplan decoded magic")
    assert_eq!(dec_pplan.flags, @expected_flags, "[#{id}] ash_pplan decoded flags")
    assert_eq!(dec_pplan.offset_bytes, offset_bytes, "[#{id}] ash_pplan decoded offset_bytes")
    assert_eq!(dec_pplan.payload_len, payload_len, "[#{id}] ash_pplan decoded payload_len")
    assert_eq!(dec_pplan.alignment_bytes, @expected_alignment_bytes, "[#{id}] ash_pplan decoded alignment_bytes")
    assert_eq!(dec_pplan.reserved, @expected_reserved, "[#{id}] ash_pplan decoded reserved")
    assert_eq!(AshPPlan.ArrowBlackboard.validate(expected_wire), {:ok, dec_pplan}, "[#{id}] ash_pplan validate(wire)")
    assert_eq!(AshPPlan.ArrowBlackboard.encode(dec_pplan), {:ok, expected_wire}, "[#{id}] ash_pplan round-trip encode")

    # 2. ash_a2a encode_header + decode_header + valid_header?
    wire_a2a =
      case AshA2A.ArrowBlackboard.encode_header(fields) do
        {:ok, bin} -> bin
        other -> fail!("[#{id}] ash_a2a encode_header/1 failed: #{inspect(other)}")
      end

    assert_eq!(byte_size(wire_a2a), 64, "[#{id}] ash_a2a wire byte_size")
    assert_eq!(wire_a2a, expected_wire, "[#{id}] ash_a2a encode_header/1 wire parity")
    assert_eq!(AshA2A.ArrowBlackboard.encode_header(offset_bytes, payload_len), {:ok, expected_wire}, "[#{id}] ash_a2a encode_header/2")
    assert_eq!(AshA2A.ArrowBlackboard.valid_header?(expected_wire), true, "[#{id}] ash_a2a valid_header?")

    dec_a2a =
      case AshA2A.ArrowBlackboard.decode_header(expected_wire) do
        {:ok, hdr} -> hdr
        other -> fail!("[#{id}] ash_a2a decode_header failed: #{inspect(other)}")
      end

    assert_eq!(dec_a2a.magic, @expected_magic, "[#{id}] ash_a2a decoded magic")
    assert_eq!(dec_a2a.flags, @expected_flags, "[#{id}] ash_a2a decoded flags")
    assert_eq!(dec_a2a.offset_bytes, offset_bytes, "[#{id}] ash_a2a decoded offset_bytes")
    assert_eq!(dec_a2a.payload_len, payload_len, "[#{id}] ash_a2a decoded payload_len")
    assert_eq!(dec_a2a.alignment_bytes, @expected_alignment_bytes, "[#{id}] ash_a2a decoded alignment_bytes")
    assert_eq!(AshA2A.ArrowBlackboard.encode_header(dec_a2a), {:ok, expected_wire}, "[#{id}] ash_a2a round-trip encode_header")

    # 3. smalt encode + decode + validate + new
    wire_smalt =
      case Smalt.ArrowBlackboard.encode(fields) do
        {:ok, bin} -> bin
        other -> fail!("[#{id}] smalt encode failed: #{inspect(other)}")
      end

    assert_eq!(byte_size(wire_smalt), 64, "[#{id}] smalt wire byte_size")
    assert_eq!(wire_smalt, expected_wire, "[#{id}] smalt encode wire parity")

    {:ok, new_smalt} = Smalt.ArrowBlackboard.new(offset_bytes, payload_len)
    assert_eq!(Smalt.ArrowBlackboard.encode(new_smalt), {:ok, expected_wire}, "[#{id}] smalt new->encode")

    dec_smalt =
      case Smalt.ArrowBlackboard.decode(expected_wire) do
        {:ok, hdr} -> hdr
        other -> fail!("[#{id}] smalt decode failed: #{inspect(other)}")
      end

    assert_eq!(dec_smalt.magic, @expected_magic, "[#{id}] smalt decoded magic")
    assert_eq!(dec_smalt.flags, @expected_flags, "[#{id}] smalt decoded flags")
    assert_eq!(dec_smalt.offset_bytes, offset_bytes, "[#{id}] smalt decoded offset_bytes")
    assert_eq!(dec_smalt.payload_len, payload_len, "[#{id}] smalt decoded payload_len")
    assert_eq!(dec_smalt.alignment_bytes, @expected_alignment_bytes, "[#{id}] smalt decoded alignment_bytes")
    assert_eq!(dec_smalt.reserved, @expected_reserved, "[#{id}] smalt decoded reserved")
    assert_eq!(Smalt.ArrowBlackboard.validate(dec_smalt), :ok, "[#{id}] smalt validate(struct)")
    assert_eq!(Smalt.ArrowBlackboard.encode(dec_smalt), {:ok, expected_wire}, "[#{id}] smalt round-trip encode")

    # 4. Cross-repo byte-for-byte parity
    unless wire_pplan == wire_a2a and wire_a2a == wire_smalt and wire_smalt == expected_wire do
      fail!("[#{id}] cross-repo byte-for-byte parity mismatch")
    end
  end

  defp verify_negative_vector!(id, fields, expected_wire) do
    refusal = {:error, @expected_refusal}

    # 1. ash_pplan 0xEB10 refusal
    assert_eq!(AshPPlan.ArrowBlackboard.decode(expected_wire), refusal, "[#{id}] ash_pplan decode")
    assert_eq!(AshPPlan.ArrowBlackboard.validate(expected_wire), refusal, "[#{id}] ash_pplan validate(wire)")
    assert_eq!(AshPPlan.ArrowBlackboard.encode(fields), refusal, "[#{id}] ash_pplan encode(fields)")
    assert_eq!(AshPPlan.ArrowBlackboard.validate(fields), refusal, "[#{id}] ash_pplan validate(fields)")

    # 2. ash_a2a 0xEB10 refusal
    assert_eq!(AshA2A.ArrowBlackboard.decode_header(expected_wire), refusal, "[#{id}] ash_a2a decode_header")
    assert_eq!(AshA2A.ArrowBlackboard.valid_header?(expected_wire), false, "[#{id}] ash_a2a valid_header?")
    assert_eq!(AshA2A.ArrowBlackboard.encode_header(fields), refusal, "[#{id}] ash_a2a encode_header(fields)")

    # 3. smalt 0xEB10 refusal
    assert_eq!(Smalt.ArrowBlackboard.decode(expected_wire), refusal, "[#{id}] smalt decode")
    assert_eq!(Smalt.ArrowBlackboard.from_le_bytes(expected_wire), refusal, "[#{id}] smalt from_le_bytes")
    assert_eq!(Smalt.ArrowBlackboard.encode(fields), refusal, "[#{id}] smalt encode(fields)")
    assert_eq!(Smalt.ArrowBlackboard.validate(fields), refusal, "[#{id}] smalt validate(fields)")
  end

  defp decode_hex!(hex, expected_bytes, label) when is_binary(hex) do
    case Base.decode16(hex, case: :mixed) do
      {:ok, bin} when byte_size(bin) == expected_bytes ->
        bin

      {:ok, bin} ->
        fail!("#{label}: expected #{expected_bytes} bytes, got #{byte_size(bin)}")

      :error ->
        fail!("#{label}: invalid hex string")
    end
  end

  defp assert_eq!(actual, expected, label) do
    if actual == expected do
      :ok
    else
      fail!("#{label}: expected #{inspect(expected)}, got #{inspect(actual)}")
    end
  end

  defp fail!(msg) do
    IO.puts(:stderr, "FAIL: #{msg}")
    System.halt(1)
  end
end

Affidavit.ElixirBlackboardVectorVerifier.run(System.argv())
