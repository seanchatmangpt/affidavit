#!/usr/bin/env elixir

defmodule Affidavit.ElixirAutonomicLoopVectorVerifier do
  @moduledoc """
  Zero-dependency Elixir 3-repo vector parity runner for the canonical closed
  5-stage autonomic cybernetic loop contract (`affidavit.autonomic_loop.v1`).

  Loads:
    * `ash_pplan/lib/ash_pplan/autonomic_loop.ex` (`AshPPlan.AutonomicLoop`)
    * `ash_a2a/lib/ash_a2a/arrow_blackboard.ex` (`AshA2A.ArrowBlackboard`, required alias)
    * `ash_a2a/lib/ash_a2a/autonomic_loop.ex` (`AshA2A.AutonomicLoop`)
    * `smalt/lib/smalt/autonomic_loop.ex` (`Smalt.AutonomicLoop`)

  Verifies exact 16/16 parity (5 positive OK + 11 negative refusal vectors across
  `0xE501`, `0xE546`, `0xE547`, `0xE812`) against
  `fixtures/autonomic_loop_vectors.json`.

  Standing: `PARTIAL_ALIVE`, `ga_eligible: false`.
  """

  @expected_schema "affidavit.autonomic_loop.v1"
  @expected_contract_version "v26.12.19"
  @expected_standing "PARTIAL_ALIVE"
  @expected_tier "PAPER_FIRST_PRIVATE_IMPL"
  @expected_u64_max 0xFFFF_FFFF_FFFF_FFFF

  @expected_stages %{
    "1" => "Sense(OCEL2)",
    "2" => "Plan(HTN-FOND/POWL2)",
    "3" => "Admit(Kappa/Lease)",
    "4" => "Actuate(A2A/MCP)",
    "5" => "Receipt(Feedback)"
  }

  @expected_kappa_verdicts %{
    "1" => "Admit",
    "2" => "Refuse",
    "3" => "Partial"
  }

  @expected_refusal_codes %{
    "0xE501" => %{"variant" => "E501BadEnvelope", "u16" => 0xE501},
    "0xE546" => %{"variant" => "E546StaleOrDestroyedEpoch", "u16" => 0xE546},
    "0xE547" => %{"variant" => "E547BrokenCausalLink", "u16" => 0xE547},
    "0xE812" => %{"variant" => "E812IfrRefusal", "u16" => 0xE812}
  }

  # Minimal pure-Elixir JSON parser (stdlib only; matches verify_elixir_blackboard_vectors.exs).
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

    fleet_root =
      Keyword.get(opts, :fleet_root) ||
        System.get_env("FLEET_ROOT") ||
        Path.expand("..", affidavit_root)

    vectors_path =
      Keyword.get(opts, :vectors) ||
        System.get_env("AUTONOMIC_LOOP_VECTORS_PATH") ||
        Path.join([affidavit_root, "fixtures", "autonomic_loop_vectors.json"])

    unless File.regular?(vectors_path) do
      fail!("vectors file not found: #{vectors_path}")
    end

    source_files = [
      {:ash_pplan, Path.join([fleet_root, "ash_pplan", "lib", "ash_pplan", "autonomic_loop.ex"])},
      {:ash_a2a_blackboard, Path.join([fleet_root, "ash_a2a", "lib", "ash_a2a", "arrow_blackboard.ex"])},
      {:ash_a2a, Path.join([fleet_root, "ash_a2a", "lib", "ash_a2a", "autonomic_loop.ex"])},
      {:smalt, Path.join([fleet_root, "smalt", "lib", "smalt", "autonomic_loop.ex"])}
    ]

    for {label, path} <- source_files do
      unless File.regular?(path) do
        fail!("missing #{label} adapter file: #{path}")
      end

      Code.require_file(path)
    end

    fixture = vectors_path |> File.read!() |> MiniJson.parse!()
    verify_fixture_metadata!(fixture)
    verify_adapter_metadata!()

    refusal_map = Map.fetch!(fixture, "refusal_codes")
    vectors = Map.fetch!(fixture, "vectors")
    results = Enum.map(vectors, &verify_vector(&1, refusal_map))

    pos_count = Enum.count(results, &(&1.expected == "OK"))
    neg_count = Enum.count(results, &(&1.expected != "OK"))
    total = length(results)

    IO.puts(
      "PASS: #{total}/#{total} autonomic loop vectors verified across 3 Elixir adapters (ash_pplan, ash_a2a, smalt)"
    )

    IO.puts("  positive (OK transitions):                  #{pos_count}/5")
    IO.puts("  negative (0xE501/0xE546/0xE547/0xE812):     #{neg_count}/11")

    IO.puts(
      "  standing=#{@expected_standing} ga_eligible=false contract_version=#{@expected_contract_version}"
    )

    :ok
  end

  defp verify_fixture_metadata!(fixture) do
    assert_eq!(fixture["schema"], @expected_schema, "fixture schema")
    assert_eq!(fixture["contract_version"], @expected_contract_version, "fixture contract_version")
    assert_eq!(fixture["standing"], @expected_standing, "fixture standing")
    assert_eq!(fixture["ga_eligible"], false, "fixture ga_eligible")
    assert_eq!(fixture["implementation_tier"], @expected_tier, "fixture implementation_tier")

    assert_eq!(
      fixture["foss_steward_exemption_claimed"],
      false,
      "fixture foss_steward_exemption_claimed"
    )

    assert_eq!(fixture["stages"], @expected_stages, "fixture stages")
    assert_eq!(fixture["kappa_verdicts"], @expected_kappa_verdicts, "fixture kappa_verdicts")
    assert_eq!(fixture["refusal_codes"], @expected_refusal_codes, "fixture refusal_codes")

    counts = fixture["vector_counts"]
    assert_eq!(counts["positive"], 5, "fixture vector_counts.positive")
    assert_eq!(counts["negative"], 11, "fixture vector_counts.negative")
    assert_eq!(counts["total"], 16, "fixture vector_counts.total")

    vectors = fixture["vectors"]

    unless is_list(vectors) and length(vectors) == 16 do
      fail!(
        "expected exactly 16 vectors in fixture, got #{inspect(is_list(vectors) && length(vectors))}"
      )
    end

    pos_count = Enum.count(vectors, &(&1["expected"] == "OK"))
    neg_count = Enum.count(vectors, &(&1["expected"] != "OK"))

    unless pos_count == 5 and neg_count == 11 do
      fail!("expected 5 OK and 11 negative vectors, got OK=#{pos_count} negative=#{neg_count}")
    end
  end

  defp verify_adapter_metadata! do
    # AshPPlan.AutonomicLoop
    assert_eq!(
      AshPPlan.AutonomicLoop.contract_version(),
      @expected_contract_version,
      "ash_pplan contract_version"
    )

    assert_eq!(AshPPlan.AutonomicLoop.u64_max(), @expected_u64_max, "ash_pplan u64_max")

    assert_eq!(
      AshPPlan.AutonomicLoop.stages(),
      %{sense: 1, plan: 2, admit: 3, actuate: 4, receipt: 5},
      "ash_pplan stages"
    )

    assert_eq!(
      AshPPlan.AutonomicLoop.kappa_verdicts(),
      %{admit: 1, refuse: 2, partial: 3},
      "ash_pplan kappa_verdicts"
    )

    assert_eq!(
      AshPPlan.AutonomicLoop.refusal_codes(),
      %{
        E501BadEnvelope: 0xE501,
        E546StaleOrDestroyedEpoch: 0xE546,
        E547BrokenCausalLink: 0xE547,
        E812IfrRefusal: 0xE812
      },
      "ash_pplan refusal_codes"
    )

    # AshA2A.AutonomicLoop
    assert_eq!(
      AshA2A.AutonomicLoop.contract_version(),
      @expected_contract_version,
      "ash_a2a contract_version"
    )

    assert_eq!(
      AshA2A.AutonomicLoop.stages(),
      %{
        1 => "Sense(OCEL2)",
        2 => "Plan(HTN-FOND/POWL2)",
        3 => "Admit(Kappa/Lease)",
        4 => "Actuate(A2A/MCP)",
        5 => "Receipt(Feedback)"
      },
      "ash_a2a stages"
    )

    assert_eq!(
      AshA2A.AutonomicLoop.kappa_verdicts(),
      %{1 => "Admit", 2 => "Refuse", 3 => "Partial"},
      "ash_a2a kappa_verdicts"
    )

    a2a_codes = AshA2A.AutonomicLoop.refusal_codes()
    assert_eq!(a2a_codes[0xE501], :E501BadEnvelope, "ash_a2a refusal 0xE501")
    assert_eq!(a2a_codes[0xE546], :E546StaleOrDestroyedEpoch, "ash_a2a refusal 0xE546")
    assert_eq!(a2a_codes[0xE547], :E547BrokenCausalLink, "ash_a2a refusal 0xE547")
    assert_eq!(a2a_codes[0xE812], :E812IfrRefusal, "ash_a2a refusal 0xE812")
    assert_eq!(a2a_codes[0xEB0A], :EB0AEdgeTransportViolation, "ash_a2a refusal 0xEB0A")
    assert_eq!(a2a_codes[0xEB10], :EB10BlackboardAlignment, "ash_a2a refusal 0xEB10")

    assert_eq!(
      AshA2A.AutonomicLoop.standing_metadata(),
      %{
        standing: :partial_alive,
        ga_eligible: false,
        implementation_tier: :paper_first_private_impl,
        foss_steward_exemption_claimed: false
      },
      "ash_a2a standing_metadata"
    )

    # Smalt.AutonomicLoop
    assert_eq!(
      Smalt.AutonomicLoop.stages(),
      %{1 => :sense, 2 => :plan, 3 => :admit, 4 => :actuate, 5 => :receipt},
      "smalt stages"
    )

    assert_eq!(
      Smalt.AutonomicLoop.kappa_verdicts(),
      %{1 => :admit, 2 => :refuse, 3 => :partial},
      "smalt kappa_verdicts"
    )

    smalt_codes = Smalt.AutonomicLoop.refusal_codes()
    assert_eq!(smalt_codes[0xE501], :E501BadEnvelope, "smalt refusal 0xE501")
    assert_eq!(smalt_codes[0xE546], :E546StaleOrDestroyedEpoch, "smalt refusal 0xE546")
    assert_eq!(smalt_codes[0xE547], :E547BrokenCausalLink, "smalt refusal 0xE547")
    assert_eq!(smalt_codes[0xE812], :E812IfrRefusal, "smalt refusal 0xE812")
    assert_eq!(smalt_codes[0xEB0A], :EB0AEdgeTransportViolation, "smalt refusal 0xEB0A")
    assert_eq!(smalt_codes[0xEB10], :EB10BlackboardAlignment, "smalt refusal 0xEB10")

    assert_eq!(Smalt.AutonomicLoop.standing(), :PARTIAL_ALIVE, "smalt standing")
    assert_eq!(Smalt.AutonomicLoop.ga_eligible?(), false, "smalt ga_eligible?")
    assert_eq!(Smalt.AutonomicLoop.release_face_mode(), @expected_tier, "smalt release_face_mode")

    assert_eq!(
      Smalt.AutonomicLoop.foss_steward_exemption_claimed?(),
      false,
      "smalt foss_steward_exemption_claimed?"
    )

    assert_eq!(Smalt.AutonomicLoop.tls_profile(), "0.20.3", "smalt tls_profile")
  end

  defp verify_vector(vec, refusal_map) do
    id = Map.fetch!(vec, "id")
    expected = Map.fetch!(vec, "expected")
    expected_refusal = Map.fetch!(vec, "expected_refusal")
    expected_u16 = Map.fetch!(vec, "expected_u16")
    from_stage = Map.fetch!(vec, "from_stage")
    to_stage = Map.fetch!(vec, "to_stage")
    from_epoch = Map.fetch!(vec, "from_epoch")
    to_epoch = Map.fetch!(vec, "to_epoch")
    kappa = Map.fetch!(vec, "kappa")

    unless is_binary(id) and is_binary(expected) and is_integer(expected_u16) and
             is_integer(from_stage) and is_integer(to_stage) and
             is_integer(from_epoch) and is_integer(to_epoch) and is_integer(kappa) do
      fail!("malformed vector field types for #{inspect(id)}")
    end

    expected_result =
      case expected do
        "OK" ->
          assert_eq!(expected_refusal, nil, "[#{id}] OK expected_refusal")
          assert_eq!(expected_u16, 0, "[#{id}] OK expected_u16")
          :ok

        hex when is_binary(hex) ->
          meta =
            case Map.fetch(refusal_map, hex) do
              {:ok, m} -> m
              :error -> fail!("[#{id}] unknown expected refusal hex: #{inspect(hex)}")
            end

          parsed_u16 = parse_hex_u16!(hex, "[#{id}] expected")
          assert_eq!(parsed_u16, expected_u16, "[#{id}] hex vs expected_u16")
          assert_eq!(meta["u16"], expected_u16, "[#{id}] refusal_codes u16 parity")
          assert_eq!(expected_refusal, meta["variant"], "[#{id}] expected_refusal variant")

          variant_atom = String.to_existing_atom(expected_refusal)
          assert_eq!(
            AshPPlan.AutonomicLoop.refusal_codes()[variant_atom],
            expected_u16,
            "[#{id}] ash_pplan refusal variant code"
          )

          assert_eq!(
            AshA2A.AutonomicLoop.refusal_codes()[expected_u16],
            variant_atom,
            "[#{id}] ash_a2a refusal variant atom"
          )

          assert_eq!(
            Smalt.AutonomicLoop.refusal_name(expected_u16),
            {:ok, variant_atom},
            "[#{id}] smalt refusal_name"
          )

          {:error, expected_u16}
      end

    r_pplan_vt =
      AshPPlan.AutonomicLoop.validate_transition(from_stage, to_stage, from_epoch, to_epoch, kappa)

    r_pplan_vlt =
      AshPPlan.AutonomicLoop.validate_loop_transition(
        from_stage,
        to_stage,
        from_epoch,
        to_epoch,
        kappa
      )

    r_a2a_vt =
      AshA2A.AutonomicLoop.validate_transition(from_stage, to_stage, from_epoch, to_epoch, kappa)

    r_a2a_vlt =
      AshA2A.AutonomicLoop.validate_loop_transition(
        from_stage,
        to_stage,
        from_epoch,
        to_epoch,
        kappa
      )

    r_smalt_vt =
      Smalt.AutonomicLoop.validate_transition(from_stage, to_stage, from_epoch, to_epoch, kappa)

    r_smalt_vlt =
      Smalt.AutonomicLoop.validate_loop_transition(
        from_stage,
        to_stage,
        from_epoch,
        to_epoch,
        kappa
      )

    assert_eq!(r_pplan_vt, expected_result, "[#{id}] ash_pplan validate_transition/5")
    assert_eq!(r_pplan_vlt, expected_result, "[#{id}] ash_pplan validate_loop_transition/5")
    assert_eq!(r_a2a_vt, expected_result, "[#{id}] ash_a2a validate_transition/5")
    assert_eq!(r_a2a_vlt, expected_result, "[#{id}] ash_a2a validate_loop_transition/5")
    assert_eq!(r_smalt_vt, expected_result, "[#{id}] smalt validate_transition/5")
    assert_eq!(r_smalt_vlt, expected_result, "[#{id}] smalt validate_loop_transition/5")

    unless r_pplan_vt == r_a2a_vt and r_a2a_vt == r_smalt_vt do
      fail!("[#{id}] cross-repo parity mismatch")
    end

    %{id: id, expected: expected}
  end

  defp parse_hex_u16!("0x" <> hex, label) when byte_size(hex) == 4 do
    case Integer.parse(hex, 16) do
      {val, ""} when val >= 0 and val <= 0xFFFF -> val
      _ -> fail!("#{label}: invalid u16 hex #{inspect("0x" <> hex)}")
    end
  end

  defp parse_hex_u16!(other, label) do
    fail!("#{label}: expected 0xXXXX u16 hex string, got #{inspect(other)}")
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

Affidavit.ElixirAutonomicLoopVectorVerifier.run(System.argv())
