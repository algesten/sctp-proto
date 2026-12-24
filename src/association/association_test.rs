use crate::chunk::chunk_i_forward_tsn::ChunkIForwardTsnStream;
use crate::chunk::{Chunk, chunk_init::ChunkInit};
use crate::config::DEFAULT_SCTP_PORT;
use crate::config::generate_snap_token;

use super::*;

const ACCEPT_CH_SIZE: usize = 16;

fn create_association(config: TransportConfig) -> Association {
    Association::new(
        None,
        Arc::new(config),
        1400,
        0,
        SocketAddr::from_str("0.0.0.0:0").unwrap(),
        None,
        Instant::now(),
    )
}

#[test]
fn test_assoc_is_closing() {
    let closing_states = [
        AssociationState::ShutdownSent,
        AssociationState::ShutdownAckSent,
        AssociationState::ShutdownPending,
        AssociationState::ShutdownReceived,
    ];

    for state in [
        AssociationState::Closed,
        AssociationState::CookieWait,
        AssociationState::CookieEchoed,
        AssociationState::Established,
    ] {
        let a = Association {
            state,
            ..Default::default()
        };

        assert!(!a.is_closing(), "{state} should not be closing");
    }

    for state in closing_states {
        let a = Association {
            state,
            ..Default::default()
        };

        assert!(a.is_closing(), "{state} should be closing");
        assert!(!a.is_closed(), "{state} should not be closed");
    }
}

fn outgoing_reset(rsn: u32, stream_id: StreamId) -> ChunkReconfig {
    ChunkReconfig {
        param_a: Some(Box::new(ParamOutgoingResetRequest {
            reconfig_request_sequence_number: rsn,
            stream_identifiers: vec![stream_id],
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn insert_active_reset(a: &mut Association, rsn: u32, stream_id: StreamId) {
    a.reconfigs.insert(rsn, outgoing_reset(rsn, stream_id));
    a.active_reconfig = Some(rsn);
}

fn insert_queued_reset(a: &mut Association, rsn: u32, stream_id: StreamId) {
    let reset = outgoing_reset(rsn, stream_id);
    a.reconfigs.insert(rsn, reset.clone());
    let packet = a.create_packet(vec![Box::new(reset)]);
    a.control_queue.push_back(packet);
}

fn reconfig_response_result(packets: &[Packet], rsn: u32) -> Option<ReconfigResult> {
    packets.iter().find_map(|packet| {
        packet.chunks.iter().find_map(|chunk| {
            let reconfig = chunk.as_any().downcast_ref::<ChunkReconfig>()?;
            reconfig
                .param_a
                .iter()
                .chain(reconfig.param_b.iter())
                .find_map(|param| {
                    let response = param.as_any().downcast_ref::<ParamReconfigResponse>()?;
                    (response.reconfig_response_sequence_number == rsn).then_some(response.result)
                })
        })
    })
}

#[test]
fn test_reconfig_in_progress_timeout_does_not_consume_retry_budget() -> Result<()> {
    let now = Instant::now();
    let rsn = 7;
    let mut a = create_association(
        TransportConfig::default()
            .with_max_init_retransmits(Some(0))
            .with_rto_initial_ms(1),
    );

    insert_active_reset(&mut a, rsn, 1);
    a.timers.start(Timer::Reconfig, now, a.rto_mgr.get_rto());

    let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
        reconfig_response_sequence_number: rsn,
        result: ReconfigResult::InProgress,
    });
    a.handle_reconfig_param(&response, &mut vec![])?;

    // The outbound path restarts the timer after processing InProgress. RFC
    // 6525 section 5.2.7 H2 requires the next expiry to retransmit without
    // incrementing the error counter.
    a.timers
        .restart_if_stale(Timer::Reconfig, now, a.rto_mgr.get_rto());
    let deadline = a.timers.get(Timer::Reconfig).unwrap();
    a.handle_timeout(deadline);

    assert!(a.reconfigs.contains_key(&rsn));
    assert!(a.will_retransmit_reconfig);
    Ok(())
}

#[test]
fn test_reset_complete_only_for_successful_reconfig_response() -> Result<()> {
    let rsn = 7;
    let stream_id = 1;

    for result in [
        ReconfigResult::SuccessNop,
        ReconfigResult::SuccessPerformed,
        ReconfigResult::Denied,
        ReconfigResult::ErrorWrongSsn,
        ReconfigResult::ErrorRequestAlreadyInProgress,
        ReconfigResult::ErrorBadSequenceNumber,
        ReconfigResult::InProgress,
        ReconfigResult::Unknown,
    ] {
        let mut a = Association::default();
        a.pending_reset_completions.insert(stream_id);
        insert_active_reset(&mut a, rsn, stream_id);

        let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
            reconfig_response_sequence_number: rsn,
            result,
        });
        a.handle_reconfig_param(&response, &mut vec![])?;

        let completed = matches!(
            a.poll(),
            Some(Event::Stream(StreamEvent::ResetComplete { id })) if id == stream_id
        );
        let should_complete = matches!(
            result,
            ReconfigResult::SuccessNop | ReconfigResult::SuccessPerformed
        );
        assert_eq!(completed, should_complete, "unexpected result for {result}");
    }

    Ok(())
}

#[test]
fn test_reconfig_retransmission_failure_is_terminal() {
    let rsn = 7;
    let stream_id = 1;
    let mut a = Association::default();
    a.pending_reset_completions.insert(stream_id);
    insert_active_reset(&mut a, rsn, stream_id);

    a.on_retransmission_failure(Timer::Reconfig);

    assert!(matches!(
        a.poll(),
        Some(Event::Stream(StreamEvent::ResetFailed {
            id,
            reason: StreamResetError::Failed,
        })) if id == stream_id
    ));
}

#[test]
fn test_ambiguous_reset_failure_keeps_existing_stream_quarantined() -> Result<()> {
    let stream_id = 1;
    let mut a = Association {
        state: AssociationState::Established,
        my_next_tsn: 1,
        ..Default::default()
    };
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );

    a.stream(stream_id)?.stop()?;
    let _ = a.gather_outbound(Instant::now());
    assert!(a.active_reconfig.is_some());

    a.on_retransmission_failure(Timer::Reconfig);

    assert!(a.failed_reset_streams.contains(&stream_id));
    assert!(
        !a.stream(stream_id)?.is_writable(),
        "an unacknowledged reset may have succeeded at the peer, so old SSNs remain unsafe"
    );
    Ok(())
}

#[test]
fn test_denied_reset_emits_terminal_event_and_remains_quarantined() -> Result<()> {
    let rsn = 7;
    let stream_id = 1;
    let mut a = Association::default();
    a.pending_reset_completions.insert(stream_id);
    insert_active_reset(&mut a, rsn, stream_id);

    let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
        reconfig_response_sequence_number: rsn,
        result: ReconfigResult::Denied,
    });
    a.handle_reconfig_param(&response, &mut vec![])?;

    assert!(matches!(
        a.poll(),
        Some(Event::Stream(StreamEvent::ResetFailed {
            id,
            reason: StreamResetError::Denied,
        })) if id == stream_id
    ));
    assert!(!a.pending_reset_completions.contains(&stream_id));
    assert!(
        matches!(
            a.open_stream(stream_id, PayloadProtocolIdentifier::Binary),
            Err(Error::ErrStreamResetPending)
        ),
        "the quarantine must prevent the failed stream ID from being reused"
    );
    Ok(())
}

#[test]
fn test_reset_complete_preserves_stream_generations() {
    let stream_id = 1;
    let mut a = Association::default();

    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );
    a.unregister_stream(stream_id, true);

    // Incoming DATA can recreate an id while the previous reciprocal reset is
    // still pending. A second reset of that id is a distinct generation.
    assert!(a.get_or_create_stream(stream_id).is_some());
    a.unregister_stream(stream_id, true);

    a.emit_reset_complete([stream_id]);
    a.emit_reset_complete([stream_id]);

    let mut finished = 0;
    let mut reset_complete = 0;
    while let Some(event) = a.poll() {
        match event {
            Event::Stream(StreamEvent::Finished { id }) if id == stream_id => finished += 1,
            Event::Stream(StreamEvent::ResetComplete { id }) if id == stream_id => {
                reset_complete += 1;
            }
            _ => {}
        }
    }

    assert_eq!(finished, 2);
    assert_eq!(reset_complete, 2);
}

#[test]
fn test_reset_complete_preserves_generations_through_responses() -> Result<()> {
    let stream_id = 1;
    let first_rsn = 7;
    let second_rsn = 8;
    let mut a = Association::default();

    // Two Finished events for the same stream ID represent two distinct
    // incarnations. Each successful reset response must complete one.
    a.pending_reset_completions.insert(stream_id);
    a.pending_reset_completions.insert(stream_id);
    a.reconfigs
        .insert(first_rsn, outgoing_reset(first_rsn, stream_id));
    a.reconfigs
        .insert(second_rsn, outgoing_reset(second_rsn, stream_id));

    for rsn in [first_rsn, second_rsn] {
        a.active_reconfig = Some(rsn);
        let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
            reconfig_response_sequence_number: rsn,
            result: ReconfigResult::SuccessPerformed,
        });
        a.handle_reconfig_param(&response, &mut vec![])?;
    }

    let reset_complete = core::iter::from_fn(|| a.poll())
        .filter(|event| {
            matches!(
                event,
                Event::Stream(StreamEvent::ResetComplete { id }) if *id == stream_id
            )
        })
        .count();

    assert_eq!(
        reset_complete, 2,
        "each completed stream generation needs its own ResetComplete"
    );
    Ok(())
}

#[test]
fn test_overlapping_generations_success_then_denied_reports_success() -> Result<()> {
    let stream_id = 1;
    let mut a = Association::default();

    a.pending_reset_completions.insert(stream_id);
    a.pending_reset_completions.insert(stream_id);
    a.reconfigs.insert(7, outgoing_reset(7, stream_id));
    a.reconfigs.insert(8, outgoing_reset(8, stream_id));

    for (rsn, result) in [
        (7, ReconfigResult::SuccessPerformed),
        (8, ReconfigResult::Denied),
    ] {
        a.active_reconfig = Some(rsn);
        let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
            reconfig_response_sequence_number: rsn,
            result,
        });
        a.handle_reconfig_param(&response, &mut vec![])?;
    }

    let reset_complete = core::iter::from_fn(|| a.poll())
        .filter(|event| {
            matches!(
                event,
                Event::Stream(StreamEvent::ResetComplete { id }) if *id == stream_id
            )
        })
        .count();

    assert_eq!(
        reset_complete, 1,
        "the successful generation still needs its ResetComplete"
    );
    Ok(())
}

#[test]
fn test_overlapping_generations_denied_then_success_reports_only_success() -> Result<()> {
    let stream_id = 1;
    let mut a = Association::default();

    a.pending_reset_completions.insert(stream_id);
    a.pending_reset_completions.insert(stream_id);
    a.reconfigs.insert(7, outgoing_reset(7, stream_id));
    a.reconfigs.insert(8, outgoing_reset(8, stream_id));

    for (rsn, result) in [
        (7, ReconfigResult::Denied),
        (8, ReconfigResult::SuccessPerformed),
    ] {
        a.active_reconfig = Some(rsn);
        let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
            reconfig_response_sequence_number: rsn,
            result,
        });
        a.handle_reconfig_param(&response, &mut vec![])?;
    }

    let reset_complete = core::iter::from_fn(|| a.poll())
        .filter(|event| {
            matches!(
                event,
                Event::Stream(StreamEvent::ResetComplete { id }) if *id == stream_id
            )
        })
        .count();

    assert_eq!(
        reset_complete, 1,
        "the denied generation must not inherit a later successful completion"
    );
    Ok(())
}

#[test]
fn test_outgoing_reset_implicitly_acknowledges_pending_request() -> Result<()> {
    let local_rsn = 7;
    let stream_id = 1;
    let mut a = Association::default();

    insert_active_reset(&mut a, local_rsn, stream_id);
    a.timers
        .start(Timer::Reconfig, Instant::now(), a.rto_mgr.get_rto());

    // RFC 6525 section 5.2.2 E1: the response sequence number carried by an
    // incoming Outgoing Reset Request acknowledges our matching request.
    let request: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 8,
        reconfig_response_sequence_number: local_rsn,
        sender_last_tsn: a.peer_last_tsn,
        stream_identifiers: vec![],
    });
    a.handle_reconfig_param(&request, &mut vec![])?;

    assert!(
        !a.reconfigs.contains_key(&local_rsn),
        "the implicitly acknowledged request must no longer be in flight"
    );
    assert!(
        a.timers.get(Timer::Reconfig).is_none(),
        "the timer must stop after the final in-flight request is acknowledged"
    );
    Ok(())
}

#[test]
fn test_outgoing_reset_does_not_ack_unsent_reciprocal() -> Result<()> {
    let stream_id = 1;
    let mut a = Association {
        my_next_tsn: 1,
        ..Default::default()
    };
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );

    // Handling this request queues a reciprocal Outgoing Reset Request in
    // `reply`, but it has not been transmitted and its timer is not running.
    let request: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 7,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: a.peer_last_tsn,
        stream_identifiers: vec![stream_id],
    });
    let mut reply = vec![];
    a.handle_reconfig_param(&request, &mut reply)?;

    let reciprocal_rsn = *a.reconfigs.keys().next().unwrap();
    assert!(!reply.is_empty());
    assert!(a.timers.get(Timer::Reconfig).is_none());

    // RFC 6525 section 5.2.2 E1 only acknowledges a request for which the
    // Re-configuration Timer is running. A peer must not be able to pre-ack
    // the queued reciprocal before the application polls it for transmission.
    let premature_ack: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 8,
        reconfig_response_sequence_number: reciprocal_rsn,
        sender_last_tsn: a.peer_last_tsn,
        stream_identifiers: vec![],
    });
    a.handle_reconfig_param(&premature_ack, &mut vec![])?;

    let reset_complete = core::iter::from_fn(|| a.poll())
        .filter(|event| {
            matches!(
                event,
                Event::Stream(StreamEvent::ResetComplete { id }) if *id == stream_id
            )
        })
        .count();
    assert_eq!(
        (a.reconfigs.contains_key(&reciprocal_rsn), reset_complete),
        (true, 0),
        "an unsent reciprocal must remain pending and cannot complete a reset"
    );
    Ok(())
}

#[test]
fn test_reset_complete_does_not_override_newer_failure() -> Result<()> {
    let stream_id = 1;
    let mut a = Association::default();

    a.pending_reset_completions.insert(stream_id);
    a.pending_reset_completions.insert(stream_id);
    a.reconfigs.insert(7, outgoing_reset(7, stream_id));
    a.reconfigs.insert(8, outgoing_reset(8, stream_id));

    for (rsn, result) in [
        (7, ReconfigResult::SuccessPerformed),
        (8, ReconfigResult::Denied),
    ] {
        a.active_reconfig = Some(rsn);
        let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
            reconfig_response_sequence_number: rsn,
            result,
        });
        a.handle_reconfig_param(&response, &mut vec![])?;
    }

    assert!(matches!(
        a.poll(),
        Some(Event::Stream(StreamEvent::ResetComplete { id })) if id == stream_id
    ));
    assert!(matches!(
        a.poll(),
        Some(Event::Stream(StreamEvent::ResetFailed {
            id,
            reason: StreamResetError::Denied,
        })) if id == stream_id
    ));
    assert!(matches!(
        a.open_stream(stream_id, PayloadProtocolIdentifier::Binary),
        Err(Error::ErrStreamResetPending)
    ));
    Ok(())
}

#[test]
fn test_reconfig_response_does_not_ack_unsent_reciprocal() -> Result<()> {
    let stream_id = 1;
    let mut a = Association {
        my_next_tsn: 1,
        ..Default::default()
    };
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );

    let request: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 7,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: a.peer_last_tsn,
        stream_identifiers: vec![stream_id],
    });
    let mut reply = vec![];
    a.handle_reconfig_param(&request, &mut reply)?;

    let reciprocal_rsn = *a.reconfigs.keys().next().unwrap();
    assert!(!reply.is_empty());
    assert!(a.timers.get(Timer::Reconfig).is_none());

    // The reciprocal is only queued in the reply and has not been transmitted.
    // RFC 6525 H1 says to ignore a response for an RSN whose timer is not running.
    let premature_response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
        reconfig_response_sequence_number: reciprocal_rsn,
        result: ReconfigResult::SuccessPerformed,
    });
    a.handle_reconfig_param(&premature_response, &mut vec![])?;

    let reset_complete = core::iter::from_fn(|| a.poll())
        .filter(|event| {
            matches!(
                event,
                Event::Stream(StreamEvent::ResetComplete { id }) if *id == stream_id
            )
        })
        .count();
    assert_eq!(
        (a.reconfigs.contains_key(&reciprocal_rsn), reset_complete),
        (true, 0),
        "RFC 6525 H1 requires a response for an RSN whose timer is not running to be ignored"
    );
    Ok(())
}

#[test]
fn test_outgoing_reset_does_not_ack_unsent_reciprocal_with_unrelated_timer() -> Result<()> {
    let stream_id = 1;
    let sent_rsn = 99;
    let mut a = Association {
        my_next_tsn: 1,
        ..Default::default()
    };
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );

    insert_active_reset(&mut a, sent_rsn, 2);
    a.timers
        .start(Timer::Reconfig, Instant::now(), a.rto_mgr.get_rto());

    // The global timer belongs to the already-sent request above. Processing
    // this incoming request queues a distinct reciprocal, but does not send it.
    let request: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 7,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: a.peer_last_tsn,
        stream_identifiers: vec![stream_id],
    });
    let mut reply = vec![];
    a.handle_reconfig_param(&request, &mut reply)?;

    let reciprocal_rsn = *a.reconfigs.keys().find(|&&rsn| rsn != sent_rsn).unwrap();
    assert!(!reply.is_empty());

    let premature_ack: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 8,
        reconfig_response_sequence_number: reciprocal_rsn,
        sender_last_tsn: a.peer_last_tsn,
        stream_identifiers: vec![3],
    });
    a.handle_reconfig_param(&premature_ack, &mut vec![])?;

    let reset_complete = core::iter::from_fn(|| a.poll())
        .filter(|event| {
            matches!(
                event,
                Event::Stream(StreamEvent::ResetComplete { id }) if *id == stream_id
            )
        })
        .count();
    assert_eq!(
        (a.reconfigs.contains_key(&reciprocal_rsn), reset_complete),
        (true, 0),
        "a timer running for another RSN must not make an unsent reciprocal acknowledgeable"
    );
    Ok(())
}

#[test]
fn test_failed_generation_stays_quarantined_after_other_success() -> Result<()> {
    let stream_id = 1;
    let mut a = Association::default();

    a.pending_reset_completions.insert(stream_id);
    a.pending_reset_completions.insert(stream_id);
    a.reconfigs.insert(7, outgoing_reset(7, stream_id));
    a.reconfigs.insert(8, outgoing_reset(8, stream_id));

    // The older generation completes, but the newer generation is denied.
    // A success for the former cannot make the latter safe to reuse.
    for (rsn, result) in [
        (7, ReconfigResult::SuccessPerformed),
        (8, ReconfigResult::Denied),
    ] {
        a.active_reconfig = Some(rsn);
        let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
            reconfig_response_sequence_number: rsn,
            result,
        });
        a.handle_reconfig_param(&response, &mut vec![])?;
    }

    assert!(matches!(
        a.open_stream(stream_id, PayloadProtocolIdentifier::Binary),
        Err(Error::ErrStreamResetPending)
    ));
    Ok(())
}

#[test]
fn test_second_reconfig_request_stays_buffered_while_timer_runs() -> Result<()> {
    let stream_id = 1;
    let sent_rsn = 99;
    let mut a = Association {
        state: AssociationState::Established,
        my_next_tsn: 1,
        ..Default::default()
    };
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );

    insert_active_reset(&mut a, sent_rsn, 2);
    a.timers
        .start(Timer::Reconfig, Instant::now(), a.rto_mgr.get_rto());

    // Processing the peer's request creates a reciprocal request while another
    // local request is already in flight. RFC 6525 section 5.1.1 requires the
    // reciprocal request to remain buffered until the running timer stops.
    let request: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 7,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: a.peer_last_tsn,
        stream_identifiers: vec![stream_id],
    });
    let mut reply = vec![];
    a.handle_reconfig_param(&request, &mut reply)?;

    let reciprocal_rsn = *a.reconfigs.keys().find(|&&rsn| rsn != sent_rsn).unwrap();
    a.control_queue.extend(reply);

    assert!(a.poll_transmit(Instant::now()).is_some());
    assert_eq!(
        a.active_reconfig,
        Some(sent_rsn),
        "a second request must remain buffered while the first request's timer runs"
    );
    assert!(a.reconfigs.contains_key(&reciprocal_rsn));
    assert_eq!(a.control_queue.len(), 1);

    let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
        reconfig_response_sequence_number: sent_rsn,
        result: ReconfigResult::SuccessPerformed,
    });
    a.handle_reconfig_param(&response, &mut vec![])?;
    assert!(a.poll_transmit(Instant::now()).is_some());
    assert_eq!(a.active_reconfig, Some(reciprocal_rsn));
    assert!(a.control_queue.is_empty());
    Ok(())
}

#[test]
fn test_peer_recreated_quarantined_stream_is_not_writable() -> Result<()> {
    let stream_id = 1;
    let mut a = Association::default();

    // The peer may start its new incoming generation before our reciprocal
    // outgoing reset is acknowledged. Reading that generation is safe, but
    // sending with a freshly initialized SSN is not yet safe.
    a.pending_reset_completions.insert(stream_id);
    insert_active_reset(&mut a, 7, stream_id);

    assert!(a.get_or_create_stream(stream_id).is_some());
    assert!(
        !a.stream(stream_id)?.is_writable(),
        "a pending reciprocal reset must quarantine the outgoing direction"
    );
    Ok(())
}

#[test]
fn test_pending_reset_blocks_existing_stream_writes() -> Result<()> {
    let stream_id = 1;
    let mut a = Association::default();
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );
    insert_active_reset(&mut a, 7, stream_id);

    assert!(
        !a.stream(stream_id)?.is_writable(),
        "new SSNs must not be assigned while an outgoing reset is pending"
    );
    Ok(())
}

#[test]
fn test_reset_completion_does_not_reopen_finished_write_half() -> Result<()> {
    let stream_id = 1;
    let rsn = 7;
    let mut a = Association::default();
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );
    insert_active_reset(&mut a, rsn, stream_id);

    // Finishing the write half is permanent, including while a reset request
    // temporarily makes the stream non-writable for protocol reasons.
    a.stream(stream_id)?.finish()?;

    let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
        reconfig_response_sequence_number: rsn,
        result: ReconfigResult::SuccessPerformed,
    });
    a.handle_reconfig_param(&response, &mut vec![])?;

    assert!(
        !a.stream(stream_id)?.is_writable(),
        "reset completion must not undo Stream::finish()"
    );
    Ok(())
}

#[test]
fn test_successful_outgoing_reset_restarts_stream_sequence_number() -> Result<()> {
    let stream_id = 1;
    let rsn = 7;
    let mut a = Association::default();
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );
    a.streams.get_mut(&stream_id).unwrap().sequence_number = 9;
    insert_active_reset(&mut a, rsn, stream_id);

    let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
        reconfig_response_sequence_number: rsn,
        result: ReconfigResult::SuccessPerformed,
    });
    a.handle_reconfig_param(&response, &mut vec![])?;

    assert_eq!(
        a.streams.get(&stream_id).unwrap().sequence_number,
        0,
        "RFC 6525 section 5.2.7 H4 requires the affected outgoing SSN to reset"
    );
    Ok(())
}

#[test]
fn test_only_one_buffered_reconfig_is_sent_when_timer_is_idle() {
    let mut a = Association {
        state: AssociationState::Established,
        ..Default::default()
    };

    for (rsn, stream_id) in [(7, 1), (8, 2)] {
        insert_queued_reset(&mut a, rsn, stream_id);
    }
    assert!(a.timers.get(Timer::Reconfig).is_none());

    assert!(a.poll_transmit(Instant::now()).is_some());
    assert_eq!(a.active_reconfig, Some(7));
    assert_eq!(a.control_queue.len(), 1);
    assert!(a.reconfigs.contains_key(&8));

    let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
        reconfig_response_sequence_number: 7,
        result: ReconfigResult::SuccessPerformed,
    });
    a.handle_reconfig_param(&response, &mut vec![]).unwrap();
    assert!(a.poll_transmit(Instant::now()).is_some());
    assert_eq!(a.active_reconfig, Some(8));
    assert!(a.control_queue.is_empty());
}

#[test]
fn test_close_discards_buffered_reconfig_requests() -> Result<()> {
    let mut a = Association {
        state: AssociationState::Established,
        ..Default::default()
    };
    insert_active_reset(&mut a, 7, 1);
    insert_queued_reset(&mut a, 8, 2);
    a.timers
        .start(Timer::Reconfig, Instant::now(), a.rto_mgr.get_rto());

    a.close()?;

    assert!(
        a.poll_transmit(Instant::now()).is_none(),
        "a closed association must not send a buffered stream-reset request"
    );
    assert!(a.active_reconfig.is_none());
    assert!(a.reconfigs.is_empty());
    Ok(())
}

#[test]
fn test_in_progress_keeps_later_request_buffered() -> Result<()> {
    let mut a = Association {
        state: AssociationState::Established,
        ..Default::default()
    };

    insert_active_reset(&mut a, 7, 1);
    insert_queued_reset(&mut a, 8, 2);
    a.timers
        .start(Timer::Reconfig, Instant::now(), a.rto_mgr.get_rto());

    let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
        reconfig_response_sequence_number: 7,
        result: ReconfigResult::InProgress,
    });
    a.handle_reconfig_param(&response, &mut vec![])?;
    assert!(a.reconfigs.contains_key(&7));

    let _ = a.poll_transmit(Instant::now());
    assert_eq!(a.active_reconfig, Some(7));
    assert_eq!(a.control_queue.len(), 1);
    Ok(())
}

#[test]
fn test_local_reset_stays_queued_while_reconfig_timer_runs() -> Result<()> {
    let mut a = Association {
        state: AssociationState::Established,
        my_next_tsn: 1,
        ..Default::default()
    };

    insert_active_reset(&mut a, 7, 1);
    a.timers
        .start(Timer::Reconfig, Instant::now(), a.rto_mgr.get_rto());
    a.send_reset_request(2)?;

    let _ = a.poll_transmit(Instant::now());
    assert_eq!(
        a.reconfigs.len(),
        1,
        "a locally initiated reset must remain queued while another request is in flight"
    );
    assert_eq!(
        a.pending_reset_streams.iter().copied().collect::<Vec<_>>(),
        [2]
    );

    let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
        reconfig_response_sequence_number: 7,
        result: ReconfigResult::SuccessPerformed,
    });
    a.handle_reconfig_param(&response, &mut vec![])?;
    assert!(a.poll_transmit(Instant::now()).is_some());
    assert_ne!(a.active_reconfig, Some(7));
    assert!(a.active_reconfig.is_some());
    assert!(a.pending_reset_streams.is_empty());
    Ok(())
}

#[test]
fn test_local_reset_does_not_overtake_pending_data() -> Result<()> {
    let mut a = Association {
        state: AssociationState::Established,
        my_next_tsn: 1,
        ..Default::default()
    };
    queue_inflight(
        &mut a,
        ChunkPayloadData {
            tsn: 1,
            user_data: Bytes::from_static(b"inflight"),
            ..Default::default()
        },
    );
    queue_pending(
        &mut a,
        ChunkPayloadData {
            stream_identifier: 1,
            beginning_fragment: true,
            ending_fragment: true,
            user_data: Bytes::from_static(b"pending"),
            ..Default::default()
        },
    );
    a.send_reset_request(1)?;

    let _ = a.poll_transmit(Instant::now());
    assert!(a.active_reconfig.is_none());
    assert!(a.reconfigs.is_empty());
    assert_eq!(a.pending_reset_streams.len(), 1);
    Ok(())
}

#[test]
fn test_local_reset_is_not_blocked_by_unrelated_pending_data() -> Result<()> {
    let reset_stream_id = 1;
    let unrelated_stream_id = 2;
    let mut a = Association {
        state: AssociationState::Established,
        my_next_tsn: 2,
        cwnd: 0,
        rwnd: 0,
        mtu: 1400,
        ..Default::default()
    };
    queue_inflight(
        &mut a,
        ChunkPayloadData {
            tsn: 1,
            stream_identifier: unrelated_stream_id,
            user_data: Bytes::from_static(b"inflight"),
            ..Default::default()
        },
    );
    queue_pending(
        &mut a,
        ChunkPayloadData {
            stream_identifier: unrelated_stream_id,
            beginning_fragment: true,
            ending_fragment: true,
            user_data: Bytes::from_static(b"flow controlled"),
            ..Default::default()
        },
    );
    a.send_reset_request(reset_stream_id)?;

    let _ = a.gather_outbound(Instant::now());

    assert!(
        a.active_reconfig.is_some(),
        "flow-controlled DATA on another stream must not starve this reset"
    );
    assert!(
        a.outbound_queue.pending_len() != 0,
        "the test requires the unrelated DATA to remain flow controlled"
    );
    Ok(())
}

#[test]
fn test_reset_sender_last_tsn_wraps_at_zero() -> Result<()> {
    let stream_id = 1;
    let mut a = Association {
        state: AssociationState::Established,
        my_next_tsn: 0,
        ..Default::default()
    };
    a.send_reset_request(stream_id)?;

    let _ = a.gather_outbound(Instant::now());

    let reset = a
        .reconfigs
        .get(&a.active_reconfig.unwrap())
        .unwrap()
        .param_a
        .as_ref()
        .and_then(|param| param.as_any().downcast_ref::<ParamOutgoingResetRequest>())
        .unwrap();
    assert_eq!(
        reset.sender_last_tsn,
        u32::MAX,
        "the TSN preceding zero must wrap to u32::MAX"
    );
    Ok(())
}

/// An association whose last assigned TSN (100, on stream 2) is still
/// unacknowledged: the ack point is 99 and the next TSN to assign is 101.
fn association_with_unacked_data_on_stream_2() -> Association {
    let mut a = Association {
        state: AssociationState::Established,
        my_next_tsn: 101,
        cumulative_tsn_ack_point: 99,
        mtu: 1400,
        ..Default::default()
    };
    queue_inflight(
        &mut a,
        ChunkPayloadData {
            tsn: 100,
            stream_identifier: 2,
            user_data: Bytes::from_static(b"unacknowledged"),
            ..Default::default()
        },
    );
    a
}

fn sender_last_tsn(a: &Association, rsn: u32) -> u32 {
    a.reconfigs
        .get(&rsn)
        .unwrap()
        .param_a
        .as_ref()
        .and_then(|param| param.as_any().downcast_ref::<ParamOutgoingResetRequest>())
        .unwrap()
        .sender_last_tsn
}

/// RFC 6525 section 5.1.2, A3: the Sender's Last Assigned TSN is the next
/// TSN to assign minus one, even while DATA of another stream below it is
/// still unacknowledged. The cumulative ack point is not a substitute.
#[test]
fn test_reset_sender_last_tsn_is_last_assigned_not_ack_point() -> Result<()> {
    let idle_stream_id = 1;
    let mut a = association_with_unacked_data_on_stream_2();
    a.send_reset_request(idle_stream_id)?;

    let _ = a.gather_outbound(Instant::now());

    let rsn = a
        .active_reconfig
        .expect("unacknowledged DATA of another stream must not hold back this reset");
    assert_eq!(
        sender_last_tsn(&a, rsn),
        100,
        "RFC 6525 section 5.1.2, A3: the last assigned TSN, not the ack point"
    );
    Ok(())
}

/// The same requirement holds for a request that waited in the control queue
/// and is refreshed when it is finally sent.
#[test]
fn test_queued_reset_sender_last_tsn_is_last_assigned_not_ack_point() -> Result<()> {
    let idle_stream_id = 1;
    let mut a = association_with_unacked_data_on_stream_2();
    insert_queued_reset(&mut a, 7, idle_stream_id);

    let _ = a.gather_outbound(Instant::now());

    assert_eq!(a.active_reconfig, Some(7));
    assert_eq!(
        sender_last_tsn(&a, 7),
        100,
        "RFC 6525 section 5.1.2, A3: the last assigned TSN, not the ack point"
    );
    Ok(())
}

#[test]
fn test_reset_request_sequence_number_wraps() -> Result<()> {
    let stream_id = 1;
    let mut a = Association {
        state: AssociationState::Established,
        my_next_tsn: 1,
        my_next_rsn: u32::MAX,
        ..Default::default()
    };
    a.send_reset_request(stream_id)?;

    let _ = a.gather_outbound(Instant::now());

    assert_eq!(a.active_reconfig, Some(u32::MAX));
    assert_eq!(
        a.my_next_rsn, 0,
        "the re-configuration request sequence number must wrap"
    );
    Ok(())
}

#[test]
fn test_local_reset_acknowledges_latest_peer_request_sequence() -> Result<()> {
    let peer_rsn = 41;
    let mut a = Association {
        state: AssociationState::Established,
        my_next_tsn: 1,
        ..Default::default()
    };

    let peer_request: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: peer_rsn,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: a.peer_last_tsn,
        stream_identifiers: vec![],
    });
    a.handle_reconfig_param(&peer_request, &mut vec![])?;
    assert_eq!(a.max_completed_reconfig_rsn, Some(peer_rsn));

    a.send_reset_request(1)?;
    let _ = a.gather_outbound(Instant::now());

    let reset = a
        .reconfigs
        .get(&a.active_reconfig.unwrap())
        .unwrap()
        .param_a
        .as_ref()
        .and_then(|param| param.as_any().downcast_ref::<ParamOutgoingResetRequest>())
        .unwrap();
    assert_eq!(
        reset.reconfig_response_sequence_number, peer_rsn,
        "RFC 6525 section 5.1.2 A4 requires the latest peer RSN in the response field"
    );
    Ok(())
}

#[test]
fn test_reciprocal_reset_covers_preexisting_pending_data() -> Result<()> {
    let stream_id = 1;
    let mut a = Association {
        state: AssociationState::Established,
        my_next_tsn: 1,
        cwnd: 1400,
        rwnd: 1400,
        mtu: 1400,
        ..Default::default()
    };
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );
    queue_pending(
        &mut a,
        ChunkPayloadData {
            stream_identifier: stream_id,
            stream_sequence_number: 4,
            beginning_fragment: true,
            ending_fragment: true,
            user_data: Bytes::from_static(b"pending"),
            ..Default::default()
        },
    );

    // Receiving the peer's outgoing reset creates a reciprocal outgoing reset.
    // DATA accepted before that request must be assigned a TSN covered by the
    // reciprocal request's Sender's Last Assigned TSN boundary, so the request
    // waits until the peer has acknowledged that DATA.
    let request: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 7,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: a.peer_last_tsn,
        stream_identifiers: vec![stream_id],
    });
    let mut reply = vec![];
    a.handle_reconfig_param(&request, &mut reply)?;
    a.control_queue.extend(reply);

    let now = Instant::now();
    let _ = a.gather_outbound(now);

    let data_tsn = a.outbound_queue.get(1).unwrap().tsn;
    assert!(
        a.active_reconfig.is_none(),
        "the reciprocal reset must wait for the acknowledgement of DATA queued before the reset"
    );
    assert_eq!(a.control_queue.len(), 1);

    // The DATA is in flight now. A further poll must still hold the request:
    // the boundary needs the peer's acknowledgement, not only a TSN.
    let _ = a.gather_outbound(now);
    assert!(
        a.active_reconfig.is_none(),
        "the reciprocal reset must stay held while the DATA is in flight"
    );
    assert_eq!(a.control_queue.len(), 1);

    a.handle_sack(
        &ChunkSelectiveAck {
            cumulative_tsn_ack: data_tsn,
            advertised_receiver_window_credit: 1400,
            ..Default::default()
        },
        now,
    )?;
    let _ = a.gather_outbound(now);

    let reciprocal = a
        .reconfigs
        .get(&a.active_reconfig.unwrap())
        .unwrap()
        .param_a
        .as_ref()
        .and_then(|param| param.as_any().downcast_ref::<ParamOutgoingResetRequest>())
        .unwrap();
    assert_eq!(
        reciprocal.sender_last_tsn, data_tsn,
        "the reciprocal reset boundary must cover DATA queued before the reset"
    );
    Ok(())
}

#[test]
fn test_peer_reset_subsumes_local_reset_waiting_for_data_ack() -> Result<()> {
    let stream_id = 1;
    let mut a = Association {
        state: AssociationState::Established,
        my_next_tsn: 2,
        my_next_rsn: 1,
        cwnd: 1400,
        rwnd: 1400,
        mtu: 1400,
        ..Default::default()
    };
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );
    queue_inflight(
        &mut a,
        ChunkPayloadData {
            tsn: 1,
            stream_identifier: stream_id,
            user_data: Bytes::from_static(b"inflight"),
            ..Default::default()
        },
    );
    a.stream(stream_id)?.close()?;
    let now = Instant::now();
    let _ = a.gather_outbound(now);

    // The peer independently closes the same stream before it has received
    // our outgoing reset. Its request queues a reciprocal for our direction.
    let request: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 7,
        reconfig_response_sequence_number: 0,
        sender_last_tsn: a.peer_last_tsn,
        stream_identifiers: vec![stream_id],
    });
    let mut reply = vec![];
    a.handle_reconfig_param(&request, &mut reply)?;
    a.control_queue.extend(reply);
    a.handle_sack(
        &ChunkSelectiveAck {
            cumulative_tsn_ack: 1,
            advertised_receiver_window_credit: 1400,
            ..Default::default()
        },
        now,
    )?;

    // Complete every concrete request produced by the simultaneous close.
    // No later application reset has started, so ResetComplete must allow reuse.
    while !a.reconfigs.is_empty() {
        let _ = a.gather_outbound(now);
        let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
            reconfig_response_sequence_number: a.active_reconfig.unwrap(),
            result: ReconfigResult::SuccessPerformed,
        });
        a.handle_reconfig_param(&response, &mut vec![])?;
    }
    assert!(core::iter::from_fn(|| a.poll()).any(|event| matches!(
        event,
        Event::Stream(StreamEvent::ResetComplete { id }) if id == stream_id
    )));
    assert_eq!(
        a.open_stream(stream_id, PayloadProtocolIdentifier::Binary)
            .map(|_| ()),
        Ok(()),
        "a completed simultaneous close must not leave an older local reset queued"
    );
    Ok(())
}

#[test]
fn test_queued_reset_is_sent_when_pending_timed_data_expires() -> Result<()> {
    let now = Instant::now();
    let stream_id = 1;
    let mut a = Association {
        state: AssociationState::Established,
        use_forward_tsn: true,
        my_next_tsn: 1,
        max_send_message_size: 100,
        max_payload_size: 100,
        cwnd: 1400,
        rwnd: 1400,
        mtu: 1400,
        ..Default::default()
    };
    let mut stream = a
        .create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
        .unwrap();
    stream.set_reliability_params(false, ReliabilityType::Timed, 0)?;
    stream.write(b"expires before transmission")?;
    insert_queued_reset(&mut a, 7, stream_id);

    let (packets, _) = a.gather_outbound(now);

    assert_eq!(a.outbound_queue.pending_len(), 0);
    assert_eq!(a.outbound_queue.inflight_len(), 0);
    assert_eq!(a.my_next_tsn, 1, "expired DATA must not receive a TSN");
    assert!(
        packets.iter().any(|raw| {
            Association::packet_reconfig_request_rsn(&Packet::unmarshal(raw).unwrap()) == Some(7)
        }),
        "expiring pending DATA must release the queued reset in the same poll"
    );
    assert_eq!(a.active_reconfig, Some(7));
    Ok(())
}

#[test]
fn test_data_above_deferred_reset_boundary_waits_for_new_generation() -> Result<()> {
    let stream_id = 1;
    let mut a = Association {
        state: AssociationState::Established,
        peer_last_tsn: 0,
        my_next_tsn: 1,
        max_receive_buffer_size: 1024,
        max_receive_message_size: 1024,
        max_payload_size: 1200,
        ..Default::default()
    };
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );

    let request: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 7,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: 1,
        stream_identifiers: vec![stream_id],
    });
    a.handle_reconfig_param(&request, &mut vec![])?;
    assert!(a.reconfig_requests.contains_key(&7));

    // TSN 2 belongs to the post-reset generation, but arrives while TSN 1 is
    // still missing and the reset therefore remains InProgress.
    a.handle_data(&ChunkPayloadData {
        tsn: 2,
        stream_identifier: stream_id,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"new"),
        ..Default::default()
    })?;

    assert!(
        a.poll().is_none(),
        "post-reset DATA must not notify the old stream generation"
    );
    assert!(
        a.stream(stream_id)?.read()?.is_none(),
        "post-reset DATA must not be readable before the reset boundary arrives"
    );

    // Once TSN 1 arrives, its payload remains readable as the last message of
    // the old generation. Held TSN 2 is released only after that generation is
    // drained, into a newly created generation whose SSN starts at zero.
    a.handle_data(&ChunkPayloadData {
        tsn: 1,
        stream_identifier: stream_id,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"old"),
        ..Default::default()
    })?;

    let message = a.stream(stream_id)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(message.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"old");

    let message = a.stream(stream_id)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(message.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"new");
    Ok(())
}

#[test]
fn test_reset_boundary_data_remains_readable_before_finished() -> Result<()> {
    let stream_id = 1;
    let mut a = Association {
        state: AssociationState::Established,
        peer_last_tsn: 0,
        my_next_tsn: 1,
        max_receive_buffer_size: 1024,
        max_receive_message_size: 1024,
        max_payload_size: 1200,
        ..Default::default()
    };
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );

    let request: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 7,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: 1,
        stream_identifiers: vec![stream_id],
    });
    a.handle_reconfig_param(&request, &mut vec![])?;

    a.handle_data(&ChunkPayloadData {
        tsn: 1,
        stream_identifier: stream_id,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"last"),
        ..Default::default()
    })?;

    loop {
        match a.poll() {
            Some(Event::Stream(StreamEvent::Readable { id })) if id == stream_id => break,
            Some(Event::Stream(StreamEvent::Finished { id })) if id == stream_id => {
                panic!("Finished must not overtake readable boundary DATA")
            }
            Some(_) => {}
            None => panic!("missing Readable event for boundary DATA"),
        }
    }

    assert!(
        a.poll().is_none(),
        "Finished must remain hidden until the readable boundary DATA is drained"
    );

    let message = a.stream(stream_id)?.read()?.unwrap();
    let mut payload = [0; 4];
    assert_eq!(message.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"last");
    assert!(matches!(
        core::iter::from_fn(|| a.poll()).find(|event| matches!(
            event,
            Event::Stream(StreamEvent::Finished { id }) if *id == stream_id
        )),
        Some(Event::Stream(StreamEvent::Finished { id })) if id == stream_id
    ));
    Ok(())
}

#[test]
fn test_successive_resets_preserve_each_unread_generation() -> Result<()> {
    let stream_id = 1;
    let mut a = Association {
        state: AssociationState::Established,
        peer_last_tsn: 0,
        my_next_tsn: 1,
        max_receive_buffer_size: 1024,
        max_receive_message_size: 1024,
        max_payload_size: 1200,
        ..Default::default()
    };
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );

    let first_reset: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 7,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: 1,
        stream_identifiers: vec![stream_id],
    });
    a.handle_reconfig_param(&first_reset, &mut vec![])?;
    a.handle_data(&ChunkPayloadData {
        tsn: 1,
        stream_identifier: stream_id,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"gen-a"),
        ..Default::default()
    })?;

    // The successor arrives while generation A is still unread.
    a.handle_data(&ChunkPayloadData {
        tsn: 2,
        stream_identifier: stream_id,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"gen-b"),
        ..Default::default()
    })?;
    let second_reset: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 8,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: 2,
        stream_identifiers: vec![stream_id],
    });
    a.handle_reconfig_param(&second_reset, &mut vec![])?;

    // Model successful reciprocal handshakes for both reset generations.
    a.emit_reset_complete([stream_id]);
    a.emit_reset_complete([stream_id]);

    let first = a.stream(stream_id)?.read()?.unwrap();
    let mut payload = [0; 5];
    assert_eq!(first.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"gen-a");

    let mut finished = 0;
    let mut reset_complete = 0;
    while reset_complete == 0 {
        match a.poll() {
            Some(Event::Stream(StreamEvent::Finished { id })) if id == stream_id => finished += 1,
            Some(Event::Stream(StreamEvent::ResetComplete { id })) if id == stream_id => {
                reset_complete += 1;
            }
            Some(_) => {}
            None => panic!("generation A terminal event was blocked by unread generation B"),
        }
    }
    assert_eq!(finished, 1);

    assert!(
        core::iter::from_fn(|| a.poll()).any(|event| matches!(
            event,
            Event::Stream(StreamEvent::Readable { id }) if id == stream_id
        )),
        "generation B must advertise readability before its Finished event"
    );

    let second = a.stream(stream_id)?.read()?.unwrap();
    let mut payload = [0; 5];
    assert_eq!(second.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"gen-b");
    assert!(
        a.stream(stream_id).is_err(),
        "generation B was also reset and must retire after it is drained"
    );

    while let Some(event) = a.poll() {
        match event {
            Event::Stream(StreamEvent::Finished { id }) if id == stream_id => finished += 1,
            Event::Stream(StreamEvent::ResetComplete { id }) if id == stream_id => {
                reset_complete += 1;
            }
            _ => {}
        }
    }
    assert_eq!(finished, 2);
    assert_eq!(reset_complete, 2);
    Ok(())
}

fn association_with_retiring_boundary_data() -> Result<Association> {
    let stream_id = 1;
    let mut a = Association {
        state: AssociationState::Established,
        peer_last_tsn: 0,
        my_next_tsn: 1,
        max_receive_buffer_size: 1024,
        max_receive_message_size: 1024,
        max_payload_size: 1200,
        use_forward_tsn: true,
        ..Default::default()
    };
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );
    let reset: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 7,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: 1,
        stream_identifiers: vec![stream_id],
    });
    a.handle_reconfig_param(&reset, &mut vec![])?;
    a.handle_data(&ChunkPayloadData {
        tsn: 1,
        stream_identifier: stream_id,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"old"),
        ..Default::default()
    })?;
    Ok(a)
}

fn assert_successor_ssn_one_is_readable(mut a: Association) -> Result<()> {
    let stream_id = 1;
    let old = a.stream(stream_id)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"old");

    a.handle_data(&ChunkPayloadData {
        tsn: 3,
        stream_identifier: stream_id,
        stream_sequence_number: 1,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"new"),
        ..Default::default()
    })?;
    let successor = a.stream(stream_id)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(successor.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"new");
    Ok(())
}

#[test]
fn test_forward_tsn_skip_is_applied_to_reset_successor() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 2,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 0,
        }],
    })?;
    assert_successor_ssn_one_is_readable(a)
}

#[test]
fn test_i_forward_tsn_skip_is_applied_to_reset_successor() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    a.handle_i_forward_tsn(&ChunkIForwardTsn {
        new_cumulative_tsn: 2,
        streams: vec![ChunkIForwardTsnStream {
            identifier: 1,
            unordered: false,
            mid: 0,
        }],
    })?;
    assert_successor_ssn_one_is_readable(a)
}

#[test]
fn test_forward_tsn_during_in_progress_reset_applies_to_old_generation() -> Result<()> {
    let stream_id = 1;
    let mut a = Association {
        state: AssociationState::Established,
        peer_last_tsn: 0,
        my_next_tsn: 1,
        max_receive_buffer_size: 1024,
        max_receive_message_size: 1024,
        max_payload_size: 1200,
        use_forward_tsn: true,
        ..Default::default()
    };
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );
    let reset: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 7,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: 1,
        stream_identifiers: vec![stream_id],
    });
    a.handle_reconfig_param(&reset, &mut vec![])?;

    // The reset has not reached its TSN boundary yet, so this skip belongs to
    // the old generation even though the association-level cumulative TSN
    // advances beyond that boundary.
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 2,
        streams: vec![ChunkForwardTsnStream {
            identifier: stream_id,
            sequence: 0,
        }],
    })?;

    a.handle_data(&ChunkPayloadData {
        tsn: 3,
        stream_identifier: stream_id,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"new"),
        ..Default::default()
    })?;
    let successor = a.stream(stream_id)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(successor.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"new");
    Ok(())
}

fn association_with_queued_second_reset() -> Result<Association> {
    let mut a = association_with_retiring_boundary_data()?;
    let second_reset: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 8,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: 2,
        stream_identifiers: vec![1],
    });
    a.handle_reconfig_param(&second_reset, &mut vec![])?;
    assert!(a.reconfig_requests.contains_key(&8));
    Ok(a)
}

fn assert_generation_c_ssn_zero_is_readable(mut a: Association) -> Result<()> {
    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"old");

    a.handle_data(&ChunkPayloadData {
        tsn: 4,
        stream_identifier: 1,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"gen-c"),
        ..Default::default()
    })?;
    let generation_c = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 5];
    assert_eq!(generation_c.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"gen-c");
    Ok(())
}

#[test]
fn test_forward_tsn_skip_is_scoped_to_queued_reset_generation() -> Result<()> {
    let mut a = association_with_queued_second_reset()?;
    a.handle_forward_tsn(&ChunkForwardTsn {
        // TSN 2 is generation B's abandoned SSN 0. TSN 3 belongs to an
        // unrelated stream, so the aggregate cumulative point cannot identify
        // which stream generation the per-stream SSN describes.
        new_cumulative_tsn: 3,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 0,
        }],
    })?;
    assert_generation_c_ssn_zero_is_readable(a)
}

#[test]
fn test_retransmitted_forward_tsn_stays_with_reset_generation() -> Result<()> {
    let mut a = association_with_queued_second_reset()?;

    // The first FORWARD-TSN advances through generation B's abandoned SSN 0
    // and lets its pending reset complete.
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 2,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 0,
        }],
    })?;
    assert!(!a.reconfig_requests.contains_key(&8));

    // If the resulting SACK is lost, the sender can legitimately repeat the
    // same stream skip while advancing over an unrelated abandoned TSN. The
    // repeated entry still belongs to generation B, not the future tail.
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 3,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 0,
        }],
    })?;

    assert_generation_c_ssn_zero_is_readable(a)
}

fn assert_successor_ssn_one_after_reused_forward_ssn(mut a: Association) -> Result<()> {
    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"old");

    a.handle_data(&ChunkPayloadData {
        tsn: 4,
        stream_identifier: 1,
        stream_sequence_number: 1,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"gen-c"),
        ..Default::default()
    })?;
    let generation_c = a
        .stream(1)?
        .read()?
        .expect("generation C SSN 1 should follow its abandoned SSN 0");
    let mut payload = [0; 5];
    assert_eq!(generation_c.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"gen-c");
    Ok(())
}

#[test]
fn test_successor_forward_tsn_can_reuse_reset_ssn() -> Result<()> {
    let mut a = association_with_queued_second_reset()?;
    for new_cumulative_tsn in [2, 3] {
        a.handle_forward_tsn(&ChunkForwardTsn {
            new_cumulative_tsn,
            streams: vec![ChunkForwardTsnStream {
                identifier: 1,
                sequence: 0,
            }],
        })?;
    }
    assert_successor_ssn_one_after_reused_forward_ssn(a)
}

#[test]
fn test_successor_i_forward_tsn_can_reuse_reset_mid() -> Result<()> {
    let mut a = association_with_queued_second_reset()?;
    for new_cumulative_tsn in [2, 3] {
        a.handle_i_forward_tsn(&ChunkIForwardTsn {
            new_cumulative_tsn,
            streams: vec![ChunkIForwardTsnStream {
                identifier: 1,
                unordered: false,
                mid: 0,
            }],
        })?;
    }
    assert_successor_ssn_one_after_reused_forward_ssn(a)
}

#[test]
fn test_repeated_old_forward_tsn_does_not_skip_later_successor_ssn() -> Result<()> {
    let mut a = association_with_queued_second_reset()?;
    for new_cumulative_tsn in [2, 3] {
        a.handle_forward_tsn(&ChunkForwardTsn {
            new_cumulative_tsn,
            streams: vec![ChunkForwardTsnStream {
                identifier: 1,
                sequence: 1,
            }],
        })?;
    }

    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());

    for (tsn, ssn, bytes) in [(4, 0, b"zero".as_slice()), (5, 1, b"one".as_slice())] {
        a.handle_data(&ChunkPayloadData {
            tsn,
            stream_identifier: 1,
            stream_sequence_number: ssn,
            beginning_fragment: true,
            ending_fragment: true,
            user_data: Bytes::copy_from_slice(bytes),
            ..Default::default()
        })?;
        let message = a
            .stream(1)?
            .read()?
            .expect("an old-generation repeat must not skip a live successor SSN");
        let mut payload = [0; 4];
        assert_eq!(message.read(&mut payload)?, bytes.len());
        assert_eq!(&payload[..bytes.len()], bytes);
    }
    Ok(())
}

#[test]
fn test_repeated_old_forward_tsn_preserves_partial_successor_above_cumulative() -> Result<()> {
    let mut a = association_with_queued_second_reset()?;
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 2,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 0,
        }],
    })?;
    a.handle_data(&ChunkPayloadData {
        tsn: 4,
        stream_identifier: 1,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: false,
        user_data: Bytes::from_static(b"live-"),
        ..Default::default()
    })?;

    // TSN 3 is unrelated to this stream. Repeating generation B's skip must
    // not discard generation C's fragment at TSN 4.
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 3,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 0,
        }],
    })?;

    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    a.handle_data(&ChunkPayloadData {
        tsn: 5,
        stream_identifier: 1,
        stream_sequence_number: 0,
        beginning_fragment: false,
        ending_fragment: true,
        user_data: Bytes::from_static(b"data"),
        ..Default::default()
    })?;

    let message = a
        .stream(1)?
        .read()?
        .expect("the successor fragments should still reassemble");
    let mut payload = [0; 9];
    assert_eq!(message.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"live-data");
    Ok(())
}

#[test]
fn test_deferred_forward_tsn_discards_partial_missing_pre_cumulative_tsn() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    let reset: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 8,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: 4,
        stream_identifiers: vec![1],
    });
    a.handle_reconfig_param(&reset, &mut vec![])?;

    // B/SSN 0 is missing its beginning at TSN 2, while B/SSN 1 is complete.
    for chunk in [
        ChunkPayloadData {
            tsn: 3,
            stream_identifier: 1,
            stream_sequence_number: 0,
            beginning_fragment: false,
            ending_fragment: true,
            user_data: Bytes::from_static(b"orphan"),
            ..Default::default()
        },
        ChunkPayloadData {
            tsn: 4,
            stream_identifier: 1,
            stream_sequence_number: 1,
            beginning_fragment: true,
            ending_fragment: true,
            user_data: Bytes::from_static(b"next"),
            ..Default::default()
        },
    ] {
        a.handle_data(&chunk)?;
    }
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 2,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 0,
        }],
    })?;

    assert_eq!(
        a.get_my_receiver_window_credit(),
        a.max_receive_buffer_size - 3 - 4,
        "the partial message missing TSN 2 must release its six bytes immediately"
    );
    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());

    let next = a
        .stream(1)?
        .read()?
        .expect("discarding abandoned SSN 0 must unblock complete SSN 1");
    let mut payload = [0; 4];
    assert_eq!(next.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"next");
    Ok(())
}

#[test]
fn test_reordered_successor_waits_before_consuming_old_forward_tsn() -> Result<()> {
    let mut a = association_with_queued_second_reset()?;
    for new_cumulative_tsn in [2, 3] {
        a.handle_forward_tsn(&ChunkForwardTsn {
            new_cumulative_tsn,
            streams: vec![ChunkForwardTsnStream {
                identifier: 1,
                sequence: 0,
            }],
        })?;
    }
    a.handle_data(&ChunkPayloadData {
        tsn: 5,
        stream_identifier: 1,
        stream_sequence_number: 1,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"one"),
        ..Default::default()
    })?;

    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    assert!(
        a.stream(1)?.read()?.is_none(),
        "SSN 1 must wait while SSN 0's post-FWD TSN is still missing"
    );

    a.handle_data(&ChunkPayloadData {
        tsn: 4,
        stream_identifier: 1,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"zero"),
        ..Default::default()
    })?;
    for expected in [b"zero".as_slice(), b"one".as_slice()] {
        let message = a
            .stream(1)?
            .read()?
            .expect("successor messages should become readable in SSN order");
        let mut payload = [0; 4];
        assert_eq!(message.read(&mut payload)?, expected.len());
        assert_eq!(&payload[..expected.len()], expected);
    }
    Ok(())
}

#[test]
fn test_reordered_successor_waits_before_consuming_repeated_old_forward_tsn() -> Result<()> {
    let mut a = association_with_queued_second_reset()?;
    for new_cumulative_tsn in [2, 3] {
        a.handle_forward_tsn(&ChunkForwardTsn {
            new_cumulative_tsn,
            streams: vec![ChunkForwardTsnStream {
                identifier: 1,
                sequence: 1,
            }],
        })?;
    }
    a.handle_data(&ChunkPayloadData {
        tsn: 5,
        stream_identifier: 1,
        stream_sequence_number: 1,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"one"),
        ..Default::default()
    })?;

    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    assert!(
        a.stream(1)?.read()?.is_none(),
        "SSN 1 must wait while SSN 0's post-FWD TSN is still missing"
    );

    a.handle_data(&ChunkPayloadData {
        tsn: 4,
        stream_identifier: 1,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"zero"),
        ..Default::default()
    })?;
    for expected in [b"zero".as_slice(), b"one".as_slice()] {
        let message = a
            .stream(1)?
            .read()?
            .expect("successor messages should become readable in SSN order");
        let mut payload = [0; 4];
        assert_eq!(message.read(&mut payload)?, expected.len());
        assert_eq!(&payload[..expected.len()], expected);
    }
    Ok(())
}

#[test]
fn test_successor_forward_tsn_releases_covered_out_of_order_message() -> Result<()> {
    let mut a = association_with_queued_second_reset()?;
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 2,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 0,
        }],
    })?;
    a.handle_data(&ChunkPayloadData {
        tsn: 5,
        stream_identifier: 1,
        stream_sequence_number: 1,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"one"),
        ..Default::default()
    })?;

    // The sender did not receive the gap acknowledgement for TSN 5 and
    // abandons both missing SSN 0 and the already-complete SSN 1.
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 5,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 1,
        }],
    })?;

    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());

    let successor = a
        .stream(1)?
        .read()?
        .expect("the successor skip must release the complete covered message");
    let mut payload = [0; 3];
    assert_eq!(successor.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"one");
    Ok(())
}

#[test]
fn test_cross_generation_forward_tsn_does_not_skip_uncovered_successor_ssn() -> Result<()> {
    let mut a = association_with_queued_second_reset()?;
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 2,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 1,
        }],
    })?;
    a.handle_data(&ChunkPayloadData {
        tsn: 4,
        stream_identifier: 1,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"zero"),
        ..Default::default()
    })?;

    // A lost SACK can make one FORWARD-TSN span old SSN 1 and successor SSN
    // 0. The old maximum SSN must not also skip successor SSN 1.
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 4,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 1,
        }],
    })?;

    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    let zero = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 4];
    assert_eq!(zero.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"zero");

    a.handle_data(&ChunkPayloadData {
        tsn: 5,
        stream_identifier: 1,
        stream_sequence_number: 1,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"one"),
        ..Default::default()
    })?;
    let one = a
        .stream(1)?
        .read()?
        .expect("the successor SSN outside the covered TSN range must remain live");
    let mut payload = [0; 3];
    assert_eq!(one.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"one");
    Ok(())
}

#[test]
fn test_successor_forward_tsn_releases_covered_message_before_lost_tail() -> Result<()> {
    let mut a = association_with_queued_second_reset()?;
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 2,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 0,
        }],
    })?;
    a.handle_data(&ChunkPayloadData {
        tsn: 4,
        stream_identifier: 1,
        stream_sequence_number: 1,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"one"),
        ..Default::default()
    })?;

    // Successor SSN 0/TSN 3 and SSN 2/TSN 5 were both abandoned. The
    // complete covered SSN 1 can be released before SSN 2 is observed.
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 5,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 2,
        }],
    })?;

    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    let one = a
        .stream(1)?
        .read()?
        .expect("covered successor data must not wait for the lost final SSN");
    let mut payload = [0; 3];
    assert_eq!(one.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"one");
    Ok(())
}

#[test]
fn test_resolved_successor_prefix_releases_message_before_stale_tail() -> Result<()> {
    let mut a = association_with_queued_second_reset()?;
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 2,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 2,
        }],
    })?;
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 3,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 2,
        }],
    })?;
    a.handle_data(&ChunkPayloadData {
        tsn: 4,
        stream_identifier: 1,
        stream_sequence_number: 1,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"one"),
        ..Default::default()
    })?;

    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    let one = a
        .stream(1)?
        .read()?
        .expect("resolved successor data must not wait for the stale old tail");
    let mut payload = [0; 3];
    assert_eq!(one.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"one");
    Ok(())
}

fn assert_covered_partial_after_unaffected_anchor_is_discarded(last_ssn: u16) -> Result<()> {
    let mut a = association_with_queued_second_reset()?;
    for new_cumulative_tsn in [2, 3] {
        a.handle_forward_tsn(&ChunkForwardTsn {
            new_cumulative_tsn,
            streams: vec![ChunkForwardTsnStream {
                identifier: 1,
                sequence: last_ssn,
            }],
        })?;
    }
    for chunk in [
        ChunkPayloadData {
            tsn: 4,
            stream_identifier: 1,
            stream_sequence_number: 1,
            beginning_fragment: false,
            ending_fragment: true,
            user_data: Bytes::from_static(b"orphan"),
            ..Default::default()
        },
        ChunkPayloadData {
            tsn: 5,
            stream_identifier: 1,
            stream_sequence_number: 0,
            beginning_fragment: true,
            ending_fragment: true,
            user_data: Bytes::from_static(b"zero"),
            ..Default::default()
        },
    ] {
        a.handle_data(&chunk)?;
    }

    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    let zero = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 4];
    assert_eq!(zero.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"zero");
    assert_eq!(
        a.get_my_receiver_window_credit(),
        a.max_receive_buffer_size,
        "the covered partial message must release its receive-window credit"
    );
    Ok(())
}

#[test]
fn test_full_forward_update_discards_covered_partial_after_anchor() -> Result<()> {
    assert_covered_partial_after_unaffected_anchor_is_discarded(1)
}

#[test]
fn test_partial_forward_update_discards_covered_partial_after_anchor() -> Result<()> {
    assert_covered_partial_after_unaffected_anchor_is_discarded(2)
}

#[test]
fn test_drained_generation_discards_retained_forward_suffix() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    let reset: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 8,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: 5,
        stream_identifiers: vec![1],
    });
    a.handle_reconfig_param(&reset, &mut vec![])?;
    a.handle_data(&ChunkPayloadData {
        tsn: 4,
        stream_identifier: 1,
        stream_sequence_number: 1,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"one"),
        ..Default::default()
    })?;
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 5,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 2,
        }],
    })?;

    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    let one = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(one.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"one");
    assert!(
        a.deferred_forward_tsns.get(&1).is_none_or(|updates| {
            updates
                .iter()
                .all(|update| update.generation_boundary != Some(5))
        }),
        "a drained reset generation must discard its retained ambiguous suffix"
    );
    Ok(())
}

#[test]
fn test_first_reset_discards_retained_tail_forward_suffix() -> Result<()> {
    let mut a = association_with_queued_second_reset()?;
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 2,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 0,
        }],
    })?;
    a.handle_data(&ChunkPayloadData {
        tsn: 4,
        stream_identifier: 1,
        stream_sequence_number: 1,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"one"),
        ..Default::default()
    })?;
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 5,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 2,
        }],
    })?;

    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    let one = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(one.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"one");
    assert!(
        a.deferred_forward_tsns[&1]
            .iter()
            .any(|update| update.generation_boundary.is_none())
    );

    let reset: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 9,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: 5,
        stream_identifiers: vec![1],
    });
    a.handle_reconfig_param(&reset, &mut vec![])?;
    assert!(
        !a.deferred_forward_tsns.contains_key(&1),
        "resetting a drained tail must discard its retained ambiguous suffix"
    );
    Ok(())
}

#[test]
fn test_i_forward_tsn_skip_is_scoped_to_queued_reset_generation() -> Result<()> {
    let mut a = association_with_queued_second_reset()?;
    a.handle_i_forward_tsn(&ChunkIForwardTsn {
        new_cumulative_tsn: 3,
        streams: vec![ChunkIForwardTsnStream {
            identifier: 1,
            unordered: false,
            mid: 0,
        }],
    })?;
    assert_generation_c_ssn_zero_is_readable(a)
}

fn assert_later_reset_claims_tail_forward_tsn(mut a: Association) -> Result<()> {
    let second_reset: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 8,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: 2,
        stream_identifiers: vec![1],
    });
    a.handle_reconfig_param(&second_reset, &mut vec![])?;

    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"old");

    a.handle_data(&ChunkPayloadData {
        tsn: 3,
        stream_identifier: 1,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"gen-c"),
        ..Default::default()
    })?;
    let generation_c = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 5];
    assert_eq!(generation_c.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"gen-c");
    Ok(())
}

#[test]
fn test_later_reset_claims_tail_forward_tsn_generation() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 2,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 0,
        }],
    })?;
    assert_later_reset_claims_tail_forward_tsn(a)
}

#[test]
fn test_later_reset_claims_tail_i_forward_tsn_generation() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    a.handle_i_forward_tsn(&ChunkIForwardTsn {
        new_cumulative_tsn: 2,
        streams: vec![ChunkIForwardTsnStream {
            identifier: 1,
            unordered: false,
            mid: 0,
        }],
    })?;
    assert_later_reset_claims_tail_forward_tsn(a)
}

fn association_with_complete_deferred_successor() -> Result<Association> {
    let mut a = association_with_retiring_boundary_data()?;
    a.handle_data(&ChunkPayloadData {
        tsn: 2,
        stream_identifier: 1,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"received"),
        ..Default::default()
    })?;
    Ok(a)
}

fn assert_received_message_survives_forward_tsn(mut a: Association) -> Result<()> {
    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"old");

    let received = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 8];
    assert_eq!(received.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"received");
    Ok(())
}

#[test]
fn test_forward_tsn_preserves_complete_deferred_message() -> Result<()> {
    let mut a = association_with_complete_deferred_successor()?;
    a.handle_forward_tsn(&ChunkForwardTsn {
        // SSN 0 was received completely; only the following SSN 1 was
        // abandoned. RFC 3758 requires the stranded complete message to be
        // made available when the skip advances the ordered stream.
        new_cumulative_tsn: 3,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 1,
        }],
    })?;
    assert_received_message_survives_forward_tsn(a)
}

#[test]
fn test_forward_tsn_preserves_out_of_order_complete_deferred_message() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;

    // Generation B's complete SSN 0 arrives above a TSN gap, so it remains in
    // both the association payload queue and the reset-generation holding map.
    a.handle_data(&ChunkPayloadData {
        tsn: 3,
        stream_identifier: 1,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"received"),
        ..Default::default()
    })?;

    // The sender may not have received the gap SACK before abandoning TSNs 2
    // and 3. Advancing the cumulative TSN must not erase a complete message
    // that this receiver already holds for the successor generation.
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 3,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 0,
        }],
    })?;

    assert_received_message_survives_forward_tsn(a)
}

#[test]
fn test_i_forward_tsn_preserves_complete_deferred_message() -> Result<()> {
    let mut a = association_with_complete_deferred_successor()?;
    a.handle_i_forward_tsn(&ChunkIForwardTsn {
        new_cumulative_tsn: 3,
        streams: vec![ChunkIForwardTsnStream {
            identifier: 1,
            unordered: false,
            mid: 1,
        }],
    })?;
    assert_received_message_survives_forward_tsn(a)
}

fn association_with_deferred_unordered_fragment() -> Result<Association> {
    let mut a = association_with_retiring_boundary_data()?;
    a.streams.get_mut(&1).unwrap().unordered = true;
    a.handle_data(&ChunkPayloadData {
        tsn: 2,
        stream_identifier: 1,
        unordered: true,
        beginning_fragment: true,
        ending_fragment: false,
        user_data: Bytes::from_static(b"orphan"),
        ..Default::default()
    })?;
    Ok(a)
}

fn assert_abandoned_unordered_fragment_is_discarded(mut a: Association) -> Result<()> {
    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"old");

    assert_eq!(
        a.streams
            .get(&1)
            .map(StreamState::get_num_bytes_in_reassembly_queue)
            .unwrap_or_default(),
        0,
        "an abandoned partial unordered message must not survive replay"
    );
    assert_eq!(a.get_my_receiver_window_credit(), a.max_receive_buffer_size);
    Ok(())
}

#[test]
fn test_forward_tsn_discards_deferred_unordered_fragment() -> Result<()> {
    let mut a = association_with_deferred_unordered_fragment()?;
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 3,
        streams: vec![],
    })?;
    assert_abandoned_unordered_fragment_is_discarded(a)
}

#[test]
fn test_i_forward_tsn_discards_deferred_unordered_fragment() -> Result<()> {
    let mut a = association_with_deferred_unordered_fragment()?;
    a.handle_i_forward_tsn(&ChunkIForwardTsn {
        new_cumulative_tsn: 3,
        streams: vec![ChunkIForwardTsnStream {
            identifier: 1,
            unordered: true,
            mid: 0,
        }],
    })?;
    assert_abandoned_unordered_fragment_is_discarded(a)
}

#[test]
fn test_forward_tsn_releases_abandoned_deferred_fragment_credit_immediately() -> Result<()> {
    let mut a = association_with_deferred_unordered_fragment()?;
    let old_generation_bytes = a
        .streams
        .get(&1)
        .unwrap()
        .get_num_bytes_in_reassembly_queue() as u32;

    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 3,
        streams: vec![],
    })?;

    assert_eq!(
        a.get_my_receiver_window_credit(),
        a.max_receive_buffer_size - old_generation_bytes,
        "abandoned successor fragments must not hold receive-window credit until the old generation drains"
    );
    Ok(())
}

#[test]
fn test_deferred_unordered_forward_tsn_updates_are_coalesced() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    a.streams.get_mut(&1).unwrap().unordered = true;

    for new_cumulative_tsn in 2..=9 {
        a.handle_forward_tsn(&ChunkForwardTsn {
            new_cumulative_tsn,
            streams: vec![],
        })?;
    }

    let updates = a.deferred_forward_tsns.get(&1).unwrap();
    assert_eq!(
        updates.len(),
        1,
        "newer unordered cumulative TSNs supersede older updates for the same generation"
    );
    assert!(matches!(
        updates.front(),
        Some(DeferredForwardTsn {
            kind: DeferredForwardTsnKind::Unordered {
                new_cumulative_tsn: 9
            },
            ..
        })
    ));
    Ok(())
}

#[test]
fn test_deferred_tail_ordered_forward_tsn_duplicates_are_coalesced() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    for new_cumulative_tsn in 2..=9 {
        a.handle_forward_tsn(&ChunkForwardTsn {
            new_cumulative_tsn,
            streams: vec![ChunkForwardTsnStream {
                identifier: 1,
                sequence: 0,
            }],
        })?;
    }

    let ordered: Vec<_> = a.deferred_forward_tsns[&1]
        .iter()
        .filter(|update| {
            update.generation_boundary.is_none()
                && matches!(update.kind, DeferredForwardTsnKind::Ordered { .. })
        })
        .collect();
    assert_eq!(
        ordered.len(),
        1,
        "lost-SACK repeats for an ambiguous tail SSN should coalesce"
    );
    Ok(())
}

#[test]
fn test_deferred_bounded_ordered_forward_tsn_updates_are_coalesced() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    let reset: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 8,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: 10,
        stream_identifiers: vec![1],
    });
    a.handle_reconfig_param(&reset, &mut vec![])?;

    for new_cumulative_tsn in 2..=9 {
        a.handle_forward_tsn(&ChunkForwardTsn {
            new_cumulative_tsn,
            streams: vec![ChunkForwardTsnStream {
                identifier: 1,
                sequence: (new_cumulative_tsn - 2) as u16,
            }],
        })?;
    }

    let ordered: Vec<_> = a.deferred_forward_tsns[&1]
        .iter()
        .filter(|update| {
            update.generation_boundary == Some(10)
                && matches!(update.kind, DeferredForwardTsnKind::Ordered { .. })
        })
        .collect();
    assert_eq!(
        ordered.len(),
        1,
        "a newer ordered skip supersedes older skips for the same reset boundary"
    );
    assert!(matches!(
        ordered[0].kind,
        DeferredForwardTsnKind::Ordered { last_ssn: 7, .. }
    ));
    Ok(())
}

#[test]
fn test_unread_retiring_stream_does_not_block_unrelated_events() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    assert!(
        a.create_stream(2, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );

    assert!(
        core::iter::from_fn(|| a.poll())
            .any(|event| matches!(event, Event::Stream(StreamEvent::Readable { id: 1 })))
    );
    assert!(a.poll().is_none(), "stream 1 Finished should still wait");

    a.handle_data(&ChunkPayloadData {
        tsn: 2,
        stream_identifier: 2,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"other"),
        ..Default::default()
    })?;

    assert!(matches!(a.poll(), Some(Event::DatagramReceived)));
    assert!(matches!(
        a.poll(),
        Some(Event::Stream(StreamEvent::Readable { id: 2 }))
    ));
    Ok(())
}

#[test]
fn test_stop_discards_unread_retiring_data_and_unblocks_finished() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    assert!(
        core::iter::from_fn(|| a.poll())
            .any(|event| matches!(event, Event::Stream(StreamEvent::Readable { id: 1 })))
    );
    assert!(a.poll().is_none(), "Finished should wait for old DATA");

    a.stream(1)?.stop()?;
    assert!(matches!(
        a.poll(),
        Some(Event::Stream(StreamEvent::Finished { id: 1 }))
    ));
    Ok(())
}

#[test]
fn test_stop_during_retirement_does_not_queue_duplicate_reset() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    assert_eq!(
        a.reconfigs.len(),
        1,
        "peer reset should queue one reciprocal"
    );
    assert!(a.pending_reset_streams.is_empty());

    a.stream(1)?.stop()?;

    assert!(
        a.pending_reset_streams.is_empty(),
        "the reciprocal already resets this outgoing stream"
    );
    assert_eq!(a.reconfigs.len(), 1);
    Ok(())
}

fn assert_shutdown_during_retirement_allows_reuse(close: bool) -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    if close {
        a.stream(1)?.close()?;
    } else {
        a.stream(1)?.stop()?;
    }

    let rsn = *a.reconfigs.keys().next().unwrap();
    a.active_reconfig = Some(rsn);
    let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
        reconfig_response_sequence_number: rsn,
        result: ReconfigResult::SuccessPerformed,
    });
    a.handle_reconfig_param(&response, &mut vec![])?;

    assert!(
        !a.streams.contains_key(&1),
        "a completed reciprocal reset must remove the locally shut down stream"
    );
    assert!(
        a.open_stream(1, PayloadProtocolIdentifier::Binary).is_ok(),
        "ResetComplete must make the retired stream id reusable"
    );
    Ok(())
}

#[test]
fn test_stop_during_retirement_allows_reuse_after_reset_complete() -> Result<()> {
    assert_shutdown_during_retirement_allows_reuse(false)
}

#[test]
fn test_close_during_retirement_allows_reuse_after_reset_complete() -> Result<()> {
    assert_shutdown_during_retirement_allows_reuse(true)
}

fn assert_reset_complete_before_shutdown_allows_reuse(close: bool) -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    let rsn = *a.reconfigs.keys().next().unwrap();
    a.active_reconfig = Some(rsn);
    let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
        reconfig_response_sequence_number: rsn,
        result: ReconfigResult::SuccessPerformed,
    });
    a.handle_reconfig_param(&response, &mut vec![])?;

    if close {
        a.stream(1)?.close()?;
    } else {
        a.stream(1)?.stop()?;
    }

    assert!(
        a.pending_reset_streams.is_empty() && a.reconfigs.is_empty(),
        "shutting down a completed retiring stream must not queue a duplicate reset"
    );
    assert!(
        !a.streams.contains_key(&1),
        "discarding the retired generation after ResetComplete must remove the stream"
    );
    assert!(
        a.open_stream(1, PayloadProtocolIdentifier::Binary).is_ok(),
        "the completed stream id should be immediately reusable"
    );
    Ok(())
}

#[test]
fn test_reset_complete_before_stop_allows_reuse() -> Result<()> {
    assert_reset_complete_before_shutdown_allows_reuse(false)
}

#[test]
fn test_reset_complete_before_close_allows_reuse() -> Result<()> {
    assert_reset_complete_before_shutdown_allows_reuse(true)
}

#[test]
fn test_stop_does_not_reopen_read_half_on_deferred_successor() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    a.handle_data(&ChunkPayloadData {
        tsn: 2,
        stream_identifier: 1,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"successor"),
        ..Default::default()
    })?;

    let mut stream = a.stream(1)?;
    stream.stop()?;
    assert_eq!(stream.read().unwrap_err(), Error::ErrStreamClosed);
    Ok(())
}

#[test]
fn test_stop_discards_deferred_successor_bytes_and_notifications() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    while a.poll().is_some() {}
    a.handle_data(&ChunkPayloadData {
        tsn: 2,
        stream_identifier: 1,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"successor"),
        ..Default::default()
    })?;

    a.stream(1)?.stop()?;

    assert_eq!(
        a.streams
            .get(&1)
            .unwrap()
            .get_num_bytes_in_reassembly_queue(),
        0,
        "stop must not strand bytes in a write-only successor"
    );
    assert_eq!(a.get_my_receiver_window_credit(), a.max_receive_buffer_size);
    assert!(
        !core::iter::from_fn(|| a.poll()).any(|event| matches!(
            event,
            Event::Stream(StreamEvent::Opened { id } | StreamEvent::Readable { id }) if id == 1
        )),
        "stop must not advertise an unreadable successor"
    );
    Ok(())
}

#[test]
fn test_finish_remains_closed_across_deferred_successor() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    a.handle_data(&ChunkPayloadData {
        tsn: 2,
        stream_identifier: 1,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"successor"),
        ..Default::default()
    })?;
    a.stream(1)?.finish()?;

    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"old");
    assert_eq!(a.streams.get(&1).unwrap().state, RecvSendState::Readable);

    let successor = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 9];
    assert_eq!(successor.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"successor");
    Ok(())
}

#[test]
fn test_close_remains_closed_across_deferred_successor() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    a.handle_data(&ChunkPayloadData {
        tsn: 2,
        stream_identifier: 1,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"successor"),
        ..Default::default()
    })?;

    a.stream(1)?.close()?;

    let successor = a.streams.get(&1).unwrap();
    assert_eq!(successor.state, RecvSendState::Closed);
    assert_eq!(successor.get_num_bytes_in_reassembly_queue(), 0);
    assert_eq!(a.get_my_receiver_window_credit(), a.max_receive_buffer_size);
    Ok(())
}

#[test]
fn test_duplicate_stream_ids_retire_only_one_generation() -> Result<()> {
    let stream_id = 1;
    let mut a = Association {
        state: AssociationState::Established,
        peer_last_tsn: 0,
        my_next_tsn: 1,
        max_receive_buffer_size: 1024,
        max_receive_message_size: 1024,
        max_payload_size: 1200,
        ..Default::default()
    };
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );
    a.handle_data(&ChunkPayloadData {
        tsn: 1,
        stream_identifier: stream_id,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"old"),
        ..Default::default()
    })?;

    let reset: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 7,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: 1,
        stream_identifiers: vec![stream_id, stream_id],
    });
    a.handle_reconfig_param(&reset, &mut vec![])?;

    assert_eq!(a.retiring_streams.get(&stream_id).unwrap().len(), 1);
    assert_eq!(a.pending_reset_completions.0.get(&stream_id), Some(&1));
    assert_eq!(
        a.reconfigs
            .values()
            .flat_map(Association::reconfig_stream_ids)
            .collect::<Vec<_>>(),
        vec![stream_id]
    );
    Ok(())
}

#[test]
fn test_reconfig_rejects_two_outgoing_resets_without_mutation() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    let boundaries_before = a.retiring_streams.get(&1).unwrap().len();
    let completions_before = a.pending_reset_completions.0.get(&1).copied();
    let reconfigs_before = a.reconfigs.len();

    let reconfig = ChunkReconfig {
        param_a: Some(Box::new(ParamOutgoingResetRequest {
            reconfig_request_sequence_number: 8,
            reconfig_response_sequence_number: u32::MAX,
            sender_last_tsn: a.peer_last_tsn,
            stream_identifiers: vec![1],
        })),
        param_b: Some(Box::new(ParamOutgoingResetRequest {
            reconfig_request_sequence_number: 9,
            reconfig_response_sequence_number: u32::MAX,
            sender_last_tsn: a.peer_last_tsn,
            stream_identifiers: vec![1],
        })),
    };
    let packet = a.create_packet(vec![Box::new(reconfig)]);
    let result = a.handle_chunk(&packet, &packet.chunks[0], Instant::now());

    assert!(result.is_err(), "two Outgoing Reset parameters are invalid");
    assert_eq!(a.retiring_streams.get(&1).unwrap().len(), boundaries_before);
    assert_eq!(
        a.pending_reset_completions.0.get(&1).copied(),
        completions_before
    );
    assert_eq!(a.reconfigs.len(), reconfigs_before);
    Ok(())
}

#[test]
fn test_stop_before_reset_boundary_does_not_leave_finished_blocked() -> Result<()> {
    let stream_id = 1;
    let mut a = Association {
        state: AssociationState::Established,
        peer_last_tsn: 0,
        my_next_tsn: 1,
        max_receive_buffer_size: 1024,
        max_receive_message_size: 1024,
        max_payload_size: 1200,
        ..Default::default()
    };
    for id in [stream_id, 2] {
        assert!(
            a.create_stream(id, false, PayloadProtocolIdentifier::Binary)
                .is_some()
        );
    }

    // TSN 2 is readable but cannot advance the cumulative point past missing
    // TSN 1, leaving time for the application to stop the read half.
    a.handle_data(&ChunkPayloadData {
        tsn: 2,
        stream_identifier: stream_id,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"discard"),
        ..Default::default()
    })?;
    let reset: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 7,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: 2,
        stream_identifiers: vec![stream_id],
    });
    a.handle_reconfig_param(&reset, &mut vec![])?;
    a.stream(stream_id)?.stop()?;

    a.handle_data(&ChunkPayloadData {
        tsn: 1,
        stream_identifier: 2,
        stream_sequence_number: 0,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"gap"),
        ..Default::default()
    })?;

    assert!(a.stream(stream_id).is_err());
    assert!(
        core::iter::from_fn(|| a.poll()).any(|event| matches!(
            event,
            Event::Stream(StreamEvent::Finished { id }) if id == stream_id
        )),
        "a stopped read half cannot be left waiting for an impossible drain"
    );
    Ok(())
}

#[test]
fn test_oversized_deferred_successor_is_rejected_before_old_read() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    a.max_receive_message_size = 3;

    let error = a
        .handle_data(&ChunkPayloadData {
            tsn: 2,
            stream_identifier: 1,
            stream_sequence_number: 0,
            beginning_fragment: true,
            ending_fragment: true,
            user_data: Bytes::from_static(b"too-big"),
            ..Default::default()
        })
        .unwrap_err();
    assert_eq!(error, Error::ErrInboundPacketTooLarge);

    let old = a.stream(1)?.read()?.unwrap();
    let mut payload = [0; 3];
    assert_eq!(old.read(&mut payload)?, payload.len());
    assert_eq!(&payload, b"old");
    Ok(())
}

#[test]
fn test_future_peer_reconfig_sequence_is_rejected() -> Result<()> {
    let stream_id = 1;
    let mut a = Association {
        peer_last_tsn: 0,
        peer_last_reconfig_rsn: 40,
        peer_reconfig_rsn_initialized: true,
        my_next_tsn: 1,
        ..Default::default()
    };
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );

    let future: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 42,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: a.peer_last_tsn,
        stream_identifiers: vec![stream_id],
    });
    let mut reply = vec![];
    a.handle_reconfig_param(&future, &mut reply)?;

    assert_eq!(
        reconfig_response_result(&reply, 42),
        Some(ReconfigResult::ErrorBadSequenceNumber)
    );
    assert_eq!(a.peer_last_reconfig_rsn, 40);
    assert!(a.max_completed_reconfig_rsn.is_none());
    assert!(a.streams.contains_key(&stream_id));

    let expected: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 41,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: a.peer_last_tsn,
        stream_identifiers: vec![stream_id],
    });
    a.handle_reconfig_param(&expected, &mut vec![])?;
    assert!(!a.streams.contains_key(&stream_id));
    assert_eq!(a.max_completed_reconfig_rsn, Some(41));
    Ok(())
}

#[test]
fn test_peer_reconfig_sequence_accepts_wrap_to_zero() -> Result<()> {
    let stream_id = 1;
    let mut a = Association {
        peer_last_tsn: 0,
        peer_last_reconfig_rsn: u32::MAX,
        peer_reconfig_rsn_initialized: true,
        my_next_tsn: 1,
        ..Default::default()
    };
    assert!(
        a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );

    let request: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 0,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: a.peer_last_tsn,
        stream_identifiers: vec![stream_id],
    });
    let mut reply = vec![];
    a.handle_reconfig_param(&request, &mut reply)?;

    assert_ne!(
        reconfig_response_result(&reply, 0),
        Some(ReconfigResult::ErrorBadSequenceNumber)
    );
    assert_eq!(a.peer_last_reconfig_rsn, 0);
    assert_eq!(a.max_completed_reconfig_rsn, Some(0));
    assert!(!a.streams.contains_key(&stream_id));
    Ok(())
}

#[test]
fn test_empty_reset_stream_list_resets_all_streams() -> Result<()> {
    let mut a = Association {
        my_next_tsn: 1,
        ..Default::default()
    };
    for stream_id in [1, 2] {
        assert!(
            a.create_stream(stream_id, false, PayloadProtocolIdentifier::Binary)
                .is_some()
        );
    }

    let request: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 7,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: a.peer_last_tsn,
        stream_identifiers: vec![],
    });
    let mut reply = vec![];
    a.handle_reconfig_param(&request, &mut reply)?;

    assert!(
        a.streams.is_empty(),
        "an omitted stream list means all streams"
    );
    let reciprocal_ids = a
        .reconfigs
        .values()
        .next()
        .map(Association::reconfig_stream_ids)
        .unwrap_or_default();
    assert!(
        reciprocal_ids.is_empty(),
        "reset-all must remain compact on the wire"
    );
    let mut completion_ids = a
        .reconfig_reset_streams
        .values()
        .next()
        .cloned()
        .unwrap_or_default();
    completion_ids.sort_unstable();
    assert_eq!(completion_ids, vec![1, 2]);
    Ok(())
}

#[test]
fn test_reset_all_reciprocal_fits_reconfig_chunk_length() -> Result<()> {
    let mut a = Association {
        my_next_tsn: 1,
        ..Default::default()
    };
    for stream_id in 0..32_758u32 {
        assert!(
            a.create_stream(
                stream_id as StreamId,
                false,
                PayloadProtocolIdentifier::Binary,
            )
            .is_some()
        );
    }

    let request: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 7,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: a.peer_last_tsn,
        stream_identifiers: vec![],
    });
    let mut reply = vec![];
    a.handle_reconfig_param(&request, &mut reply)?;

    for packet in reply {
        packet.marshal()?;
    }
    Ok(())
}

#[test]
fn test_blocked_reconfig_does_not_allow_later_rsn_to_overtake() {
    let mut a = Association {
        state: AssociationState::Established,
        my_next_tsn: 1,
        cwnd: 0,
        rwnd: 0,
        mtu: 1400,
        ..Default::default()
    };
    queue_pending(
        &mut a,
        ChunkPayloadData {
            stream_identifier: 1,
            beginning_fragment: true,
            ending_fragment: true,
            user_data: Bytes::from_static(b"pending"),
            ..Default::default()
        },
    );
    insert_queued_reset(&mut a, 7, 1);
    insert_queued_reset(&mut a, 8, 2);

    let now = Instant::now();
    let _ = a.gather_outbound(now);
    assert!(
        a.active_reconfig.is_none(),
        "RSN 8 must not overtake RSN 7 while RSN 7 waits for its DATA boundary"
    );
    assert_eq!(a.control_queue.len(), 2);

    a.cwnd = 1400;
    a.rwnd = 1400;
    let _ = a.gather_outbound(now);
    assert!(
        a.active_reconfig.is_none(),
        "RSN 8 must not overtake RSN 7 while RSN 7 waits for its DATA to be acknowledged"
    );
    assert_eq!(a.control_queue.len(), 2);

    a.handle_sack(
        &ChunkSelectiveAck {
            cumulative_tsn_ack: 1,
            advertised_receiver_window_credit: 1400,
            ..Default::default()
        },
        now,
    )
    .unwrap();
    let _ = a.gather_outbound(now);
    assert_eq!(a.active_reconfig, Some(7));
    assert_eq!(a.control_queue.len(), 1);
}

#[test]
fn test_retransmission_does_not_send_buffered_reconfigs() {
    let mut a = Association {
        state: AssociationState::Established,
        ..Default::default()
    };

    insert_active_reset(&mut a, 7, 1);
    insert_queued_reset(&mut a, 8, 2);
    a.timers
        .start(Timer::Reconfig, Instant::now(), a.rto_mgr.get_rto());
    a.will_retransmit_reconfig = true;

    let (packets, _) = a.gather_outbound(Instant::now());
    assert_eq!(
        packets.len(),
        1,
        "retransmission must include only the request associated with the running timer"
    );
}

fn association_with_inflight_data(cumulative_tsn_ack_point: u32, now: Instant) -> Association {
    let mut a = Association {
        state: AssociationState::Established,
        cumulative_tsn_ack_point,
        advanced_peer_tsn_ack_point: cumulative_tsn_ack_point,
        my_next_tsn: cumulative_tsn_ack_point.wrapping_add(4),
        cwnd: 1400,
        rwnd: 1400,
        mtu: 1400,
        ..Default::default()
    };

    for stream_sequence_number in 0..3 {
        queue_inflight(
            &mut a,
            ChunkPayloadData {
                tsn: cumulative_tsn_ack_point.wrapping_add(u32::from(stream_sequence_number) + 1),
                stream_identifier: 1,
                stream_sequence_number,
                beginning_fragment: true,
                ending_fragment: true,
                payload_type: PayloadProtocolIdentifier::Binary,
                user_data: Bytes::from_static(b"payload"),
                nsent: 1,
                since: Some(now),
                ..Default::default()
            },
        );
        let tsn = cumulative_tsn_ack_point.wrapping_add(u32::from(stream_sequence_number) + 1);
        a.outbound_queue.get_mut(tsn).unwrap().since = Some(now);
    }

    a
}

fn assert_retransmitted_packet(packet: &Packet, expected_tsns: &[u32]) {
    assert_eq!(packet.chunks.len(), expected_tsns.len());
    for (chunk, expected_tsn) in packet.chunks.iter().zip(expected_tsns) {
        let data = chunk.as_any().downcast_ref::<ChunkPayloadData>().unwrap();
        assert_eq!(data.tsn, *expected_tsn);
        assert_eq!(data.user_data, Bytes::from_static(b"payload"));
    }
}

#[test]
fn test_data_retransmission_wraps_tsn() -> Result<()> {
    let now = Instant::now();
    for cumulative_tsn in [10, u32::MAX - 1, u32::MAX] {
        let mut a = association_with_inflight_data(cumulative_tsn, now);
        let acked_tsn = cumulative_tsn.wrapping_add(2);
        a.outbound_queue.mark_as_acked(acked_tsn);
        a.on_retransmission_timeout(Timer::T3RTX, 1);

        let packets = a.get_data_packets_to_retransmit(now);
        assert_eq!(packets.len(), 1);
        let packet = Packet::unmarshal(&packets[0].marshal()?)?;
        let retransmitted_tsns = [
            cumulative_tsn.wrapping_add(1),
            cumulative_tsn.wrapping_add(3),
        ];
        assert_retransmitted_packet(&packet, &retransmitted_tsns);
        for tsn in retransmitted_tsns {
            let chunk = a.outbound_queue.get(tsn).unwrap();
            assert!(!chunk.retransmit);
            assert_eq!(chunk.nsent, 2);
        }
        assert_eq!(a.outbound_queue.get(acked_tsn).unwrap().nsent, 1);
        assert!(a.get_data_packets_to_retransmit(now).is_empty());
    }
    Ok(())
}

#[test]
fn test_poll_transmit_at_tsn_wraparound() {
    let mut a = Association {
        state: AssociationState::Established,
        cumulative_tsn_ack_point: u32::MAX,
        advanced_peer_tsn_ack_point: u32::MAX,
        ..Default::default()
    };

    assert!(a.poll_transmit(Instant::now()).is_none());
}

#[test]
fn test_zero_window_probe_wraps_tsn() -> Result<()> {
    let now = Instant::now();
    for cumulative_tsn in [u32::MAX - 1, u32::MAX] {
        let mut a = association_with_inflight_data(cumulative_tsn, now);
        a.rwnd = 0;
        a.on_retransmission_timeout(Timer::T3RTX, 1);

        let packets = a.get_data_packets_to_retransmit(now);
        assert_eq!(packets.len(), 1);
        assert_retransmitted_packet(&packets[0], &[cumulative_tsn.wrapping_add(1)]);
        for offset in [2, 3] {
            let chunk = a
                .outbound_queue
                .get(cumulative_tsn.wrapping_add(offset))
                .unwrap();
            assert!(chunk.retransmit);
            assert_eq!(chunk.nsent, 1);
        }
        assert!(a.get_data_packets_to_retransmit(now).is_empty());
    }
    Ok(())
}

#[test]
fn test_fast_retransmission_wraps_tsn() -> Result<()> {
    let now = Instant::now();
    for cumulative_tsn in [10, u32::MAX - 1, u32::MAX] {
        let mut a = association_with_inflight_data(cumulative_tsn, now);
        let acked_tsn = cumulative_tsn.wrapping_add(2);
        a.outbound_queue.mark_as_acked(acked_tsn);
        let retransmitted_tsns = [
            cumulative_tsn.wrapping_add(1),
            cumulative_tsn.wrapping_add(3),
        ];
        for tsn in retransmitted_tsns {
            a.outbound_queue.get_mut(tsn).unwrap().miss_indicator = 3;
        }
        a.will_retransmit_fast = true;

        let packets = a.gather_outbound_fast_retransmission_packets(vec![], now);
        assert_eq!(packets.len(), 1);
        assert_retransmitted_packet(&Packet::unmarshal(&packets[0])?, &retransmitted_tsns);
        for tsn in retransmitted_tsns {
            assert_eq!(a.outbound_queue.get(tsn).unwrap().nsent, 2);
        }
        assert_eq!(a.outbound_queue.get(acked_tsn).unwrap().nsent, 1);
        assert!(!a.will_retransmit_fast);
        assert_eq!(a.stats.get_num_fast_retrans(), 2);
    }
    Ok(())
}

#[test]
fn test_bundled_data_chunks_fit_in_mtu() -> Result<()> {
    // Each bundled DATA chunk takes its 16-byte header, its user data and
    // the padding to a 4-byte boundary in the packet.
    let a = Association {
        mtu: 1200,
        ..Default::default()
    };
    let mtu = a.mtu as usize;

    for len in 1..=40 {
        let chunks: Vec<ChunkPayloadData> = (0..200)
            .map(|tsn| ChunkPayloadData {
                tsn,
                user_data: Bytes::from(vec![0; len]),
                ..Default::default()
            })
            .collect();

        let packets = a.bundle_data_chunks_into_packets(chunks);
        let bundled: usize = packets.iter().map(|p| p.chunks.len()).sum();
        assert_eq!(bundled, 200);

        let chunk_size = DATA_CHUNK_HEADER_SIZE as usize + len.next_multiple_of(4);
        for (i, packet) in packets.iter().enumerate() {
            let size = packet.marshal()?.len();
            assert!(size <= mtu, "{len}-byte chunks: {size}-byte packet");
            if i + 1 < packets.len() {
                // Not split early: one more chunk would not have fit.
                assert!(size + chunk_size > mtu, "{len}-byte chunks: not full");
            }
        }
    }
    Ok(())
}

#[test]
fn test_full_size_data_chunks_are_bundled_alone() {
    // With a max_payload_size that is not a multiple of 4, a full-size chunk
    // and its padding come to a little more than the MTU. Each one still goes
    // in a packet of its own, with no empty packet before it.
    let max_payload_size = 1201;
    let a = Association {
        mtu: max_payload_size + COMMON_HEADER_SIZE + DATA_CHUNK_HEADER_SIZE,
        ..Default::default()
    };
    let chunks = (0..3)
        .map(|tsn| ChunkPayloadData {
            tsn,
            user_data: Bytes::from(vec![0; max_payload_size as usize]),
            ..Default::default()
        })
        .collect();

    let packets = a.bundle_data_chunks_into_packets(chunks);
    assert_eq!(packets.len(), 3);
    assert!(packets.iter().all(|p| p.chunks.len() == 1));
}

#[test]
fn test_cumulative_sack_wraps_tsn() -> Result<()> {
    let now = Instant::now();
    for cumulative_tsn in [10, u32::MAX - 1, u32::MAX] {
        let mut a = association_with_inflight_data(cumulative_tsn, now);
        a.timers.start(Timer::T3RTX, now, a.rto_mgr.get_rto());
        let ack_tsn = cumulative_tsn.wrapping_add(2);
        let (bytes_acked, htna) = a.process_selective_ack(
            &ChunkSelectiveAck {
                cumulative_tsn_ack: ack_tsn,
                ..Default::default()
            },
            now,
        )?;

        assert_eq!(bytes_acked, HashMap::from([(1, 14)]));
        assert_eq!(htna, ack_tsn);
        assert_eq!(a.outbound_queue.inflight_len(), 1);
        assert!(
            a.outbound_queue
                .get(cumulative_tsn.wrapping_add(3))
                .is_some()
        );
        assert!(a.timers.get(Timer::T3RTX).is_none());
    }
    Ok(())
}

#[test]
fn test_gap_sack_wraps_tsn() -> Result<()> {
    let now = Instant::now();
    for cumulative_tsn in [10, u32::MAX - 1, u32::MAX] {
        let mut sender = association_with_inflight_data(cumulative_tsn, now);
        let mut receiver = Association {
            peer_last_tsn: cumulative_tsn,
            mtu: 1400,
            ..Default::default()
        };
        for offset in [2, 3] {
            let data = sender
                .outbound_queue
                .get(cumulative_tsn.wrapping_add(offset))
                .unwrap()
                .clone();
            assert!(receiver.payload_queue.push(data, cumulative_tsn));
        }
        let sack = receiver.create_selective_ack_chunk();
        let (bytes_acked, htna) = sender.process_selective_ack(&sack, now)?;

        assert_eq!(bytes_acked, HashMap::from([(1, 14)]));
        assert_eq!(htna, cumulative_tsn.wrapping_add(3));
        assert_eq!(sender.outbound_queue.inflight_bytes(), 7);
        for offset in [1, 2, 3] {
            let data = sender
                .outbound_queue
                .get(cumulative_tsn.wrapping_add(offset))
                .unwrap();
            assert_eq!(data.acked, offset != 1);
        }
    }
    Ok(())
}

#[test]
fn withdrawn_gap_ack_restores_flight_bytes_without_releasing_credit_twice() -> Result<()> {
    use crate::chunk::chunk_selective_ack::GapAckBlock;

    let now = Instant::now();
    for base in [0, u32::MAX - 1] {
        let mut a = association_with_inflight_data(base, now);
        a.create_stream(1, false, PayloadProtocolIdentifier::Binary)
            .expect("create stream");
        let stream = a.streams.get_mut(&1).expect("stream");
        stream.first_message_id = 0;
        stream.buffered_amount = 21;
        let mut sack = ChunkSelectiveAck {
            cumulative_tsn_ack: base,
            gap_ack_blocks: vec![GapAckBlock { start: 2, end: 2 }],
            advertised_receiver_window_credit: 100,
            ..Default::default()
        };
        a.handle_sack(&sack, now)?;
        assert_eq!(a.outbound_queue.inflight_bytes(), 14);
        assert_eq!(a.stream(1)?.buffered_amount()?, 14);

        sack.gap_ack_blocks.clear();
        a.handle_sack(&sack, now)?;
        assert_eq!(a.outbound_queue.inflight_bytes(), 21);
        assert_eq!(a.rwnd, 79);
        sack.gap_ack_blocks.push(GapAckBlock { start: 2, end: 2 });
        a.handle_sack(&sack, now)?;
        assert_eq!(a.stream(1)?.buffered_amount()?, 14);

        sack.gap_ack_blocks.clear();
        sack.cumulative_tsn_ack = base.wrapping_add(2);
        a.handle_sack(&sack, now)?;
        assert_eq!(a.outbound_queue.inflight_bytes(), 7);
        assert_eq!(a.stream(1)?.buffered_amount()?, 7);
    }
    Ok(())
}

#[test]
fn test_fast_recovery_wraps_tsn() -> Result<()> {
    let now = Instant::now();
    for cumulative_tsn in [10, u32::MAX - 1, u32::MAX] {
        for in_fast_recovery in [false, true] {
            let mut a = association_with_inflight_data(cumulative_tsn, now);
            a.in_fast_recovery = in_fast_recovery;
            let htna = cumulative_tsn.wrapping_add(3);
            a.fast_recover_exit_point = htna;
            a.outbound_queue.mark_as_acked(htna);
            for offset in [1, 2] {
                a.outbound_queue
                    .get_mut(cumulative_tsn.wrapping_add(offset))
                    .unwrap()
                    .miss_indicator = 2;
            }

            a.process_fast_retransmission(cumulative_tsn, htna, true)?;

            assert!(a.in_fast_recovery);
            assert!(a.will_retransmit_fast);
            assert_eq!(a.fast_recover_exit_point, htna);
            for offset in [1, 2] {
                let chunk = a
                    .outbound_queue
                    .get(cumulative_tsn.wrapping_add(offset))
                    .unwrap();
                assert_eq!(chunk.miss_indicator, 3);
            }
            assert_eq!(a.outbound_queue.get(htna).unwrap().miss_indicator, 0);
        }
    }
    Ok(())
}

#[test]
fn test_forward_tsn_wraparound() -> Result<()> {
    let now = Instant::now();
    for cumulative_tsn in [10, u32::MAX - 1, u32::MAX] {
        for from_timeout in [false, true] {
            let mut a = association_with_inflight_data(cumulative_tsn, now);
            a.use_forward_tsn = true;
            for offset in [1, 2] {
                a.outbound_queue
                    .get_mut(cumulative_tsn.wrapping_add(offset))
                    .unwrap()
                    .abandoned = true;
            }

            if from_timeout {
                a.on_retransmission_timeout(Timer::T3RTX, 1);
            } else {
                a.handle_sack(
                    &ChunkSelectiveAck {
                        cumulative_tsn_ack: cumulative_tsn,
                        advertised_receiver_window_credit: 1400,
                        ..Default::default()
                    },
                    now,
                )?;
            }

            assert_eq!(
                a.advanced_peer_tsn_ack_point,
                cumulative_tsn.wrapping_add(2)
            );
            assert!(a.will_send_forward_tsn);
            let packets = a.gather_outbound_forward_tsn_packets(vec![]);
            assert_eq!(packets.len(), 1);
            let packet = Packet::unmarshal(&packets[0])?;
            assert_eq!(packet.chunks.len(), 1);
            let forward = packet.chunks[0]
                .as_any()
                .downcast_ref::<ChunkForwardTsn>()
                .unwrap();
            assert_eq!(forward.new_cumulative_tsn, cumulative_tsn.wrapping_add(2));
            assert_eq!(forward.streams.len(), 1);
            assert_eq!(forward.streams[0].identifier, 1);
            assert_eq!(forward.streams[0].sequence, 1);
            assert!(!a.will_send_forward_tsn);
        }
    }
    Ok(())
}

#[test]
fn test_older_completion_does_not_make_newer_generation_writable() -> Result<()> {
    let stream_id = 1;
    let mut a = Association::default();

    a.pending_reset_completions.insert(stream_id);
    a.pending_reset_completions.insert(stream_id);
    insert_active_reset(&mut a, 7, stream_id);
    insert_queued_reset(&mut a, 8, stream_id);
    a.timers
        .start(Timer::Reconfig, Instant::now(), a.rto_mgr.get_rto());

    assert!(a.get_or_create_stream(stream_id).is_some());
    assert!(!a.stream(stream_id)?.is_writable());

    let response: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
        reconfig_response_sequence_number: 7,
        result: ReconfigResult::SuccessPerformed,
    });
    a.handle_reconfig_param(&response, &mut vec![])?;

    assert!(a.reconfigs.contains_key(&8));
    assert!(
        !a.stream(stream_id)?.is_writable(),
        "an older success cannot release the newer generation's outgoing quarantine"
    );
    Ok(())
}

#[test]
fn test_stale_completion_does_not_override_newer_denial() -> Result<()> {
    let stream_id = 1;
    let mut a = Association::default();

    a.pending_reset_completions.insert(stream_id);
    insert_active_reset(&mut a, 7, stream_id);

    let success: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
        reconfig_response_sequence_number: 7,
        result: ReconfigResult::SuccessPerformed,
    });
    a.handle_reconfig_param(&success, &mut vec![])?;

    // Before the application polls generation 7's completion, the peer opens
    // and uses generation 8, then resets it. Its nonzero outgoing sequence
    // means a denied reciprocal reset must quarantine the id.
    assert!(a.get_or_create_stream(stream_id).is_some());
    a.streams.get_mut(&stream_id).unwrap().sequence_number = 1;
    a.unregister_stream(stream_id, true);
    insert_active_reset(&mut a, 8, stream_id);
    a.timers
        .start(Timer::Reconfig, Instant::now(), a.rto_mgr.get_rto());

    let denied: Box<dyn Param + Send + Sync> = Box::new(ParamReconfigResponse {
        reconfig_response_sequence_number: 8,
        result: ReconfigResult::Denied,
    });
    a.handle_reconfig_param(&denied, &mut vec![])?;

    // Polling the stale completion must not resurrect reuse permission after
    // generation 8 has already failed.
    assert!(matches!(
        a.poll(),
        Some(Event::Stream(StreamEvent::ResetComplete { id })) if id == stream_id
    ));

    assert!(matches!(
        a.open_stream(stream_id, PayloadProtocolIdentifier::Binary),
        Err(Error::ErrStreamResetPending)
    ));
    Ok(())
}

#[test]
fn test_create_forward_tsn_forward_one_abandoned() -> Result<()> {
    let mut a = Association {
        cumulative_tsn_ack_point: 9,
        advanced_peer_tsn_ack_point: 10,
        ..Default::default()
    };

    queue_inflight(
        &mut a,
        ChunkPayloadData {
            beginning_fragment: true,
            ending_fragment: true,
            tsn: 10,
            stream_identifier: 1,
            stream_sequence_number: 2,
            user_data: Bytes::from_static(b"ABC"),
            nsent: 1,
            ..Default::default()
        },
    );

    a.outbound_queue.abandon(10, &mut a.my_next_tsn).unwrap();

    let fwdtsn = a.create_forward_tsn();

    assert_eq!(10, fwdtsn.new_cumulative_tsn, "should be able to serialize");
    assert_eq!(1, fwdtsn.streams.len(), "there should be one stream");
    assert_eq!(1, fwdtsn.streams[0].identifier, "si should be 1");
    assert_eq!(2, fwdtsn.streams[0].sequence, "ssn should be 2");

    Ok(())
}

#[test]
fn test_create_forward_tsn_forward_two_abandoned_with_the_same_si() -> Result<()> {
    let mut a = Association {
        cumulative_tsn_ack_point: 9,
        advanced_peer_tsn_ack_point: 12,
        ..Default::default()
    };

    queue_inflight(
        &mut a,
        ChunkPayloadData {
            beginning_fragment: true,
            ending_fragment: true,
            tsn: 10,
            stream_identifier: 1,
            stream_sequence_number: 2,
            user_data: Bytes::from_static(b"ABC"),
            nsent: 1,
            ..Default::default()
        },
    );
    queue_inflight(
        &mut a,
        ChunkPayloadData {
            beginning_fragment: true,
            ending_fragment: true,
            tsn: 11,
            stream_identifier: 1,
            stream_sequence_number: 3,
            user_data: Bytes::from_static(b"DEF"),
            nsent: 1,
            ..Default::default()
        },
    );
    queue_inflight(
        &mut a,
        ChunkPayloadData {
            beginning_fragment: true,
            ending_fragment: true,
            tsn: 12,
            stream_identifier: 2,
            stream_sequence_number: 1,
            user_data: Bytes::from_static(b"123"),
            nsent: 1,
            ..Default::default()
        },
    );

    a.outbound_queue.abandon(10, &mut a.my_next_tsn).unwrap();
    a.outbound_queue.abandon(11, &mut a.my_next_tsn).unwrap();
    a.outbound_queue.abandon(12, &mut a.my_next_tsn).unwrap();

    let fwdtsn = a.create_forward_tsn();

    assert_eq!(12, fwdtsn.new_cumulative_tsn, "should be able to serialize");
    assert_eq!(2, fwdtsn.streams.len(), "there should be two stream");

    let mut si1ok = false;
    let mut si2ok = false;
    for s in &fwdtsn.streams {
        match s.identifier {
            1 => {
                assert_eq!(3, s.sequence, "ssn should be 3");
                si1ok = true;
            }
            2 => {
                assert_eq!(1, s.sequence, "ssn should be 1");
                si2ok = true;
            }
            _ => panic!("unexpected stream indentifier"),
        }
    }
    assert!(si1ok, "si=1 should be present");
    assert!(si2ok, "si=2 should be present");

    Ok(())
}

#[test]
fn test_handle_forward_tsn_forward_3unreceived_chunks() -> Result<()> {
    let mut a = Association {
        use_forward_tsn: true,
        ..Default::default()
    };

    let prev_tsn = a.peer_last_tsn;

    let fwdtsn = ChunkForwardTsn {
        new_cumulative_tsn: a.peer_last_tsn + 3,
        streams: vec![ChunkForwardTsnStream {
            identifier: 0,
            sequence: 0,
        }],
    };

    let p = a.handle_forward_tsn(&fwdtsn)?;

    let delayed_ack_triggered = a.delayed_ack_triggered;
    let immediate_ack_triggered = a.immediate_ack_triggered;
    assert_eq!(
        a.peer_last_tsn,
        prev_tsn + 3,
        "peerLastTSN should advance by 3 "
    );
    assert!(delayed_ack_triggered, "delayed sack should be triggered");
    assert!(
        !immediate_ack_triggered,
        "immediate sack should NOT be triggered"
    );
    assert!(p.is_empty(), "should return empty");

    Ok(())
}

#[test]
fn test_handle_forward_tsn_forward_1for1_missing() -> Result<()> {
    let mut a = Association {
        use_forward_tsn: true,
        ..Default::default()
    };

    let prev_tsn = a.peer_last_tsn;

    // this chunk is blocked by the missing chunk at tsn=1
    a.payload_queue.push(
        ChunkPayloadData {
            beginning_fragment: true,
            ending_fragment: true,
            tsn: a.peer_last_tsn + 2,
            stream_identifier: 0,
            stream_sequence_number: 1,
            user_data: Bytes::from_static(b"ABC"),
            ..Default::default()
        },
        a.peer_last_tsn,
    );

    let fwdtsn = ChunkForwardTsn {
        new_cumulative_tsn: a.peer_last_tsn + 1,
        streams: vec![ChunkForwardTsnStream {
            identifier: 0,
            sequence: 1,
        }],
    };

    let p = a.handle_forward_tsn(&fwdtsn)?;

    let delayed_ack_triggered = a.delayed_ack_triggered;
    let immediate_ack_triggered = a.immediate_ack_triggered;
    assert_eq!(
        a.peer_last_tsn,
        prev_tsn + 2,
        "peerLastTSN should advance by 2"
    );
    assert!(delayed_ack_triggered, "delayed sack should be triggered");
    assert!(
        !immediate_ack_triggered,
        "immediate sack should NOT be triggered"
    );
    assert!(p.is_empty(), "should return empty");

    Ok(())
}

#[test]
fn test_handle_forward_tsn_forward_1for2_missing() -> Result<()> {
    let mut a = Association {
        use_forward_tsn: true,
        ..Default::default()
    };

    a.use_forward_tsn = true;
    let prev_tsn = a.peer_last_tsn;

    // this chunk is blocked by the missing chunk at tsn=1
    a.payload_queue.push(
        ChunkPayloadData {
            beginning_fragment: true,
            ending_fragment: true,
            tsn: a.peer_last_tsn + 3,
            stream_identifier: 0,
            stream_sequence_number: 1,
            user_data: Bytes::from_static(b"ABC"),
            ..Default::default()
        },
        a.peer_last_tsn,
    );

    let fwdtsn = ChunkForwardTsn {
        new_cumulative_tsn: a.peer_last_tsn + 1,
        streams: vec![ChunkForwardTsnStream {
            identifier: 0,
            sequence: 1,
        }],
    };

    let p = a.handle_forward_tsn(&fwdtsn)?;

    let immediate_ack_triggered = a.immediate_ack_triggered;
    assert_eq!(
        a.peer_last_tsn,
        prev_tsn + 1,
        "peerLastTSN should advance by 1"
    );
    assert!(
        immediate_ack_triggered,
        "immediate sack should be triggered"
    );
    assert!(p.is_empty(), "should return empty");

    Ok(())
}

#[test]
fn test_handle_forward_tsn_dup_forward_tsn_chunk_should_generate_sack() -> Result<()> {
    let mut a = Association {
        use_forward_tsn: true,
        ..Default::default()
    };

    let prev_tsn = a.peer_last_tsn;

    let fwdtsn = ChunkForwardTsn {
        new_cumulative_tsn: a.peer_last_tsn,
        streams: vec![ChunkForwardTsnStream {
            identifier: 0,
            sequence: 1,
        }],
    };

    let p = a.handle_forward_tsn(&fwdtsn)?;

    let ack_state = a.ack_state;
    assert_eq!(a.peer_last_tsn, prev_tsn, "peerLastTSN should not advance");
    assert_eq!(AckState::Immediate, ack_state, "sack should be requested");
    assert!(p.is_empty(), "should return empty");

    Ok(())
}

fn queued_chunk(tsn: u32) -> ChunkPayloadData {
    ChunkPayloadData {
        beginning_fragment: true,
        ending_fragment: true,
        tsn,
        user_data: Bytes::from_static(b"ABC"),
        ..Default::default()
    }
}

/// A peer names `new_cumulative_tsn` freely, up to ~2^31 ahead in serial-number
/// arithmetic. Advancing one TSN per iteration turned that into a multi-second
/// hang per chunk; the cost must follow the queue, not the size of the jump.
#[test]
fn test_handle_forward_tsn_huge_gap_is_bounded() -> Result<()> {
    let mut a = Association {
        use_forward_tsn: true,
        ..Default::default()
    };
    let gap: u32 = 1 << 30;

    // One chunk the jump abandons, one beyond it that must survive.
    assert!(a.payload_queue.push(queued_chunk(5), 0));
    assert!(a.payload_queue.push(queued_chunk(gap + 5), 0));

    let start = Instant::now();
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: gap,
        streams: vec![],
    })?;
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "advance must be bounded by queued data, took {elapsed:?}"
    );
    assert_eq!(a.peer_last_tsn, gap, "should reach the new cumulative TSN");
    assert!(a.payload_queue.get(5).is_none(), "abandoned chunk dropped");
    assert!(a.payload_queue.get(gap + 5).is_some(), "later chunk kept");
    assert_eq!(a.payload_queue.get_num_bytes(), 3, "bytes follow the drop");

    Ok(())
}

/// The I-FORWARD-TSN handler (RFC 8260) carries its own copy of the advance.
#[test]
fn test_handle_i_forward_tsn_huge_gap_is_bounded() -> Result<()> {
    let mut a = Association {
        use_forward_tsn: true,
        ..Default::default()
    };
    let gap: u32 = 1 << 30;

    let start = Instant::now();
    a.handle_i_forward_tsn(&ChunkIForwardTsn {
        new_cumulative_tsn: gap,
        streams: vec![],
    })?;
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "advance must be bounded by queued data, took {elapsed:?}"
    );
    assert_eq!(a.peer_last_tsn, gap, "should reach the new cumulative TSN");

    Ok(())
}

#[test]
fn test_assoc_create_new_stream() -> Result<()> {
    let mut a = Association::default();

    for i in 0..ACCEPT_CH_SIZE {
        let stream_identifier =
            if let Some(s) = a.create_stream(i as u16, true, PayloadProtocolIdentifier::Unknown) {
                s.stream_identifier
            } else {
                panic!("{} should success", i);
            };
        let result = a.streams.get(&stream_identifier);
        assert!(result.is_some(), "should be in a.streams map");
    }

    let new_si = ACCEPT_CH_SIZE as u16;
    let result = a.streams.get(&new_si);
    assert!(result.is_none(), "should NOT be in a.streams map");

    let to_be_ignored = ChunkPayloadData {
        beginning_fragment: true,
        ending_fragment: true,
        tsn: a.peer_last_tsn + 1,
        stream_identifier: new_si,
        user_data: Bytes::from_static(b"ABC"),
        ..Default::default()
    };

    let p = a.handle_data(&to_be_ignored)?;
    assert!(p.is_empty(), "should return empty");

    Ok(())
}

fn handle_init_test(name: &str, initial_state: AssociationState, expect_err: bool) {
    let mut a = create_association(TransportConfig::default());
    a.set_state(initial_state);
    let pkt = Packet {
        common_header: CommonHeader {
            source_port: 5001,
            destination_port: 5002,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut init = ChunkInit {
        initial_tsn: 1234,
        num_outbound_streams: 1001,
        num_inbound_streams: 1002,
        initiate_tag: 5678,
        advertised_receiver_window_credit: 512 * 1024,
        ..Default::default()
    };
    init.set_supported_extensions();

    let result = a.handle_init(&pkt, &init);
    if expect_err {
        assert!(result.is_err(), "{} should fail", name);
        return;
    } else {
        assert!(result.is_ok(), "{} should be ok", name);
    }
    assert_eq!(
        if init.initial_tsn == 0 {
            u32::MAX
        } else {
            init.initial_tsn - 1
        },
        a.peer_last_tsn,
        "{} should match",
        name
    );
    // The peer sends on 1001 streams and accepts 1002.
    assert_eq!(1001, a.my_max_num_inbound_streams, "{} should match", name);
    assert_eq!(1002, a.my_max_num_outbound_streams, "{} should match", name);
    assert_eq!(5678, a.peer_verification_tag, "{} should match", name);
    assert_eq!(
        pkt.common_header.source_port, a.destination_port,
        "{} should match",
        name
    );
    assert_eq!(
        pkt.common_header.destination_port, a.source_port,
        "{} should match",
        name
    );
    assert!(a.use_forward_tsn, "{} should be set to true", name);
    assert_eq!(
        512 * 1024,
        a.rwnd,
        "{} rwnd should be initialized from peer's advertised_receiver_window_credit",
        name
    );
    assert_eq!(
        a.rwnd, a.ssthresh,
        "{} ssthresh should be initialized to rwnd",
        name
    );
}

#[test]
fn test_assoc_handle_init() -> Result<()> {
    handle_init_test("normal", AssociationState::Closed, false);

    handle_init_test(
        "unexpected state established",
        AssociationState::Established,
        true,
    );

    handle_init_test(
        "unexpected state shutdownAckSent",
        AssociationState::ShutdownAckSent,
        true,
    );

    handle_init_test(
        "unexpected state shutdownPending",
        AssociationState::ShutdownPending,
        true,
    );

    handle_init_test(
        "unexpected state shutdownReceived",
        AssociationState::ShutdownReceived,
        true,
    );

    handle_init_test(
        "unexpected state shutdownSent",
        AssociationState::ShutdownSent,
        true,
    );

    Ok(())
}

#[test]
fn test_assoc_max_send_message_size_default() -> Result<()> {
    let mut a = create_association(TransportConfig::default());
    assert_eq!(65536, a.max_send_message_size, "should match");

    let ppi = PayloadProtocolIdentifier::Unknown;
    let stream = a.create_stream(1, false, ppi);
    assert!(stream.is_some(), "should succeed");

    if let Some(mut s) = stream {
        let p = Bytes::from(vec![0u8; 65537]);

        if let Err(err) = s.write_sctp(&p.slice(..65536), ppi) {
            assert_ne!(
                Error::ErrOutboundPacketTooLarge,
                err,
                "should be not Error::ErrOutboundPacketTooLarge"
            );
        } else {
            panic!("should be error");
        }

        if let Err(err) = s.write_sctp(&p.slice(..65537), ppi) {
            assert_eq!(
                Error::ErrOutboundPacketTooLarge,
                err,
                "should be Error::ErrOutboundPacketTooLarge"
            );
        } else {
            panic!("should be error");
        }
    }

    Ok(())
}

#[test]
fn test_assoc_max_send_message_size_explicit() -> Result<()> {
    let mut a = create_association(TransportConfig::default().with_max_send_message_size(30000));
    assert_eq!(30000, a.max_send_message_size, "should match");

    let ppi = PayloadProtocolIdentifier::Unknown;
    let stream = a.create_stream(1, false, ppi);
    assert!(stream.is_some(), "should succeed");

    if let Some(mut s) = stream {
        let p = Bytes::from(vec![0u8; 30001]);

        if let Err(err) = s.write_sctp(&p.slice(..30000), ppi) {
            assert_ne!(
                Error::ErrOutboundPacketTooLarge,
                err,
                "should be not Error::ErrOutboundPacketTooLarge"
            );
        } else {
            panic!("should be error");
        }

        if let Err(err) = s.write_sctp(&p.slice(..30001), ppi) {
            assert_eq!(
                Error::ErrOutboundPacketTooLarge,
                err,
                "should be Error::ErrOutboundPacketTooLarge"
            );
        } else {
            panic!("should be error");
        }
    }

    Ok(())
}

#[test]
fn test_assoc_max_receive_message_size_default() -> Result<()> {
    let mut a = create_association(TransportConfig::default());
    assert_eq!(65536, a.max_receive_message_size, "should match");

    let p = Bytes::from(vec![0u8; 65537]);

    let size_ok = ChunkPayloadData {
        beginning_fragment: true,
        ending_fragment: true,
        tsn: a.peer_last_tsn + 1,
        stream_identifier: 1,
        user_data: p.slice(..65536),
        ..Default::default()
    };

    assert!(a.handle_data(&size_ok).is_ok(), "should succeed");

    let too_large = ChunkPayloadData {
        beginning_fragment: true,
        ending_fragment: true,
        tsn: a.peer_last_tsn + 1,
        stream_identifier: 1,
        user_data: p,
        ..Default::default()
    };

    if let Err(err) = a.handle_data(&too_large) {
        assert_eq!(
            Error::ErrInboundPacketTooLarge,
            err,
            "should be Error::ErrInboundPacketTooLarge"
        );
    } else {
        panic!("should be error");
    }

    Ok(())
}

#[test]
fn test_assoc_max_receive_message_size_explicit() -> Result<()> {
    let mut a = create_association(TransportConfig::default().with_max_receive_message_size(1024));
    assert_eq!(1024, a.max_receive_message_size, "should match");

    let first_chunk = ChunkPayloadData {
        beginning_fragment: true,
        ending_fragment: true,
        tsn: a.peer_last_tsn + 1,
        stream_identifier: 1,
        user_data: Bytes::from(vec![0u8; 512]),
        ..Default::default()
    };

    assert!(a.handle_data(&first_chunk).is_ok(), "should succeed");

    let second_chunk = ChunkPayloadData {
        beginning_fragment: true,
        ending_fragment: true,
        tsn: a.peer_last_tsn + 1,
        stream_identifier: 1,
        user_data: Bytes::from(vec![0u8; 513]),
        ..Default::default()
    };

    if let Err(err) = a.handle_data(&second_chunk) {
        assert_eq!(
            Error::ErrInboundPacketTooLarge,
            err,
            "should be Error::ErrInboundPacketTooLarge"
        );
    } else {
        panic!("should be error");
    }

    Ok(())
}

#[test]
fn test_assoc_max_message_size_asymmetric() -> Result<()> {
    let config = TransportConfig::default()
        .with_max_send_message_size(1024)
        .with_max_receive_message_size(30000);

    let mut a = create_association(config);
    assert_eq!(1024, a.max_send_message_size, "should match");
    assert_eq!(30000, a.max_receive_message_size, "should match");

    let ppi = PayloadProtocolIdentifier::Unknown;
    let stream = a.create_stream(1, false, ppi);
    assert!(stream.is_some(), "should succeed");

    if let Some(mut s) = stream {
        let p = Bytes::from(vec![0u8; 1025]);

        if let Err(err) = s.write_sctp(&p.slice(..1024), ppi) {
            assert_ne!(
                Error::ErrOutboundPacketTooLarge,
                err,
                "should be not Error::ErrOutboundPacketTooLarge"
            );
        } else {
            panic!("should be error");
        }

        if let Err(err) = s.write_sctp(&p.slice(..1025), ppi) {
            assert_eq!(
                Error::ErrOutboundPacketTooLarge,
                err,
                "should be Error::ErrOutboundPacketTooLarge"
            );
        } else {
            panic!("should be error");
        }
    }

    let p = Bytes::from(vec![0u8; 30001]);

    let size_ok = ChunkPayloadData {
        beginning_fragment: true,
        ending_fragment: true,
        tsn: a.peer_last_tsn + 1,
        stream_identifier: 1,
        user_data: p.slice(..30000),
        ..Default::default()
    };

    assert!(a.handle_data(&size_ok).is_ok(), "should succeed");

    let too_large = ChunkPayloadData {
        beginning_fragment: true,
        ending_fragment: true,
        tsn: a.peer_last_tsn + 1,
        stream_identifier: 1,
        user_data: p,
        ..Default::default()
    };

    if let Err(err) = a.handle_data(&too_large) {
        assert_eq!(
            Error::ErrInboundPacketTooLarge,
            err,
            "should be Error::ErrInboundPacketTooLarge"
        );
    } else {
        panic!("should be error");
    }

    Ok(())
}

#[test]
fn test_generate_out_of_band_init() {
    let config = TransportConfig::default();
    let init_bytes = generate_snap_token(&config).unwrap();

    // Parse it back to validate
    let parsed = ChunkInit::unmarshal(&init_bytes).unwrap();

    assert!(!parsed.is_ack, "Should be INIT, not INIT ACK");
    assert!(parsed.initiate_tag != 0, "Initiate tag should not be zero");
    assert_eq!(
        parsed.num_outbound_streams,
        u16::MAX,
        "Outbound streams should be u16::MAX in the token"
    );
    assert_eq!(
        parsed.num_inbound_streams,
        u16::MAX,
        "Inbound streams should use the default configured limit"
    );
    assert_eq!(
        parsed.advertised_receiver_window_credit,
        config.max_receive_buffer_size(),
        "ARWND should match config"
    );
}

#[test]
fn test_generate_out_of_band_init_with_custom_config() {
    let config = TransportConfig::default()
        .with_max_receive_buffer_size(2_000_000)
        .with_max_num_outbound_streams(256)
        .with_max_num_inbound_streams(512);

    let init_bytes = generate_snap_token(&config).unwrap();
    let parsed = ChunkInit::unmarshal(&init_bytes).unwrap();

    assert_eq!(parsed.num_outbound_streams, u16::MAX);
    assert_eq!(parsed.num_inbound_streams, 512);
    assert_eq!(parsed.advertised_receiver_window_credit, 2_000_000);
}

#[test]
fn test_generate_out_of_band_init_uniqueness() {
    // Each call to generate_snap_token creates a new INIT with unique random tags.
    let config1 = TransportConfig::default();
    let config2 = TransportConfig::default();

    let init1 = generate_snap_token(&config1).unwrap();
    let init2 = generate_snap_token(&config2).unwrap();

    let parsed1 = ChunkInit::unmarshal(&init1).unwrap();
    let parsed2 = ChunkInit::unmarshal(&init2).unwrap();

    // Initiate tags should be different (random)
    assert_ne!(
        parsed1.initiate_tag, parsed2.initiate_tag,
        "Initiate tags should be unique across calls"
    );

    // Initial TSNs should be different (random)
    assert_ne!(
        parsed1.initial_tsn, parsed2.initial_tsn,
        "Initial TSNs should be unique across calls"
    );
}

#[test]
fn test_out_of_band_association_creation() {
    let local_config = Arc::new(TransportConfig::default());
    let remote_config = TransportConfig::default();
    let max_payload_size = 1200;

    let local_init_bytes = generate_snap_token(&local_config).unwrap();
    let remote_init_bytes = generate_snap_token(&remote_config).unwrap();

    let local_init = ChunkInit::unmarshal(&local_init_bytes).unwrap();
    let remote_init = ChunkInit::unmarshal(&remote_init_bytes).unwrap();

    let remote_addr: SocketAddr = "192.168.1.1:5000".parse().unwrap();

    let assoc = Association::new_with_out_of_band_init(
        local_config.clone(),
        max_payload_size,
        remote_addr,
        None,
        local_init.clone(),
        remote_init.clone(),
    )
    .expect("Should create out-of-band init association");

    // Verify the association is in ESTABLISHED state
    assert_eq!(
        assoc.state(),
        AssociationState::Established,
        "Out-of-band init association should be in ESTABLISHED state"
    );

    // Verify handshake is marked complete
    assert!(
        assoc.handshake_completed,
        "Out-of-band init association should have handshake completed"
    );

    // Verify verification tags
    assert_eq!(
        assoc.my_verification_tag, local_init.initiate_tag,
        "My verification tag should match local init"
    );
    assert_eq!(
        assoc.peer_verification_tag, remote_init.initiate_tag,
        "Peer verification tag should match remote init"
    );

    // Verify TSN setup
    assert_eq!(
        assoc.my_next_tsn, local_init.initial_tsn,
        "My next TSN should match local init"
    );
    assert_eq!(
        assoc.peer_last_tsn,
        remote_init.initial_tsn.wrapping_sub(1),
        "Peer last TSN should be remote init TSN - 1"
    );

    // Verify rwnd
    assert_eq!(
        assoc.rwnd, remote_init.advertised_receiver_window_credit,
        "rwnd should match remote advertised credit"
    );
}

#[test]
fn test_out_of_band_association_stream_negotiation() {
    let config = Arc::new(
        TransportConfig::default()
            .with_max_num_outbound_streams(100)
            .with_max_num_inbound_streams(200),
    );

    let remote_config = TransportConfig::default();

    let local_init_bytes = generate_snap_token(&config).unwrap();
    let remote_init_bytes = generate_snap_token(&remote_config).unwrap();

    let local_init = ChunkInit::unmarshal(&local_init_bytes).unwrap();
    let remote_init = ChunkInit::unmarshal(&remote_init_bytes).unwrap();

    assert_eq!(local_init.num_outbound_streams, u16::MAX);
    assert_eq!(local_init.num_inbound_streams, 200);
    assert_eq!(remote_init.num_outbound_streams, u16::MAX);
    assert_eq!(remote_init.num_inbound_streams, u16::MAX);

    let remote_addr: SocketAddr = "192.168.1.1:5000".parse().unwrap();

    let assoc = Association::new_with_out_of_band_init(
        config.clone(),
        1200,
        remote_addr,
        None,
        local_init,
        remote_init,
    )
    .expect("Should create out-of-band init association");

    // The outbound limit should be clamped by the local config, since the
    // remote token always offers u16::MAX.
    // my_max_num_outbound_streams = min(config.max_out=100, remote_in=MAX) = 100
    assert_eq!(
        assoc.my_max_num_outbound_streams, 100,
        "Outbound streams should be clamped by local config"
    );

    assert_eq!(
        assoc.my_max_num_inbound_streams, 200,
        "Inbound streams should follow the local token"
    );
}

/// The peer is held to the inbound stream count in the local token, which is
/// the only count it was given, and to the outbound count in its own token.
#[test]
fn test_out_of_band_inbound_streams_follow_the_tokens() -> Result<()> {
    let remote_addr: SocketAddr = "192.168.1.1:5000".parse().unwrap();
    let association = |config: TransportConfig, local_inbound: u16, remote_outbound: u16| {
        let token = |config: &TransportConfig| {
            ChunkInit::unmarshal(&generate_snap_token(config).unwrap()).unwrap()
        };
        let local_init = ChunkInit {
            num_inbound_streams: local_inbound,
            ..token(&config)
        };
        let remote_init = ChunkInit {
            num_outbound_streams: remote_outbound,
            ..token(&TransportConfig::default())
        };
        Association::new_with_out_of_band_init(
            Arc::new(config),
            1200,
            remote_addr,
            None,
            local_init,
            remote_init,
        )
    };

    // A token that accepts 65,535 streams, with a config that says 4.
    let config = TransportConfig::default().with_max_num_inbound_streams(4);
    let mut a = association(config, u16::MAX, u16::MAX)?;
    let tsn = a.peer_last_tsn;
    let reply = a.handle_data(&one_byte_stream_message(tsn + 1, 10, 0))?;
    assert!(error_causes(&reply).is_empty());
    assert!(a.streams.contains_key(&10));

    // A token that accepts 4 streams, then a peer that sends on 4 streams.
    for (local_inbound, remote_outbound) in [(4, u16::MAX), (u16::MAX, 4)] {
        let mut a = association(TransportConfig::default(), local_inbound, remote_outbound)?;
        let tsn = a.peer_last_tsn;
        let reply = a.handle_data(&one_byte_stream_message(tsn + 1, 3, 0))?;
        assert!(error_causes(&reply).is_empty());
        let reply = a.handle_data(&one_byte_stream_message(tsn + 2, 4, 0))?;
        assert_eq!(error_causes(&reply), [(1, vec![0, 4, 0, 0])]);
        assert_eq!(a.streams.len(), 1);
    }
    Ok(())
}

#[test]
fn test_out_of_band_connected_event() {
    let local_config = Arc::new(TransportConfig::default());
    let remote_config = TransportConfig::default();

    let local_init_bytes = generate_snap_token(&local_config).unwrap();
    let remote_init_bytes = generate_snap_token(&remote_config).unwrap();

    let local_init = ChunkInit::unmarshal(&local_init_bytes).unwrap();
    let remote_init = ChunkInit::unmarshal(&remote_init_bytes).unwrap();

    let remote_addr: SocketAddr = "192.168.1.1:5000".parse().unwrap();

    let mut assoc = Association::new_with_out_of_band_init(
        local_config.clone(),
        1200,
        remote_addr,
        None,
        local_init,
        remote_init,
    )
    .expect("Should create out-of-band init association");

    // Poll should return a Connected event
    let event = assoc.poll();
    assert!(
        matches!(event, Some(Event::Connected)),
        "Should emit Connected event, got {:?}",
        event
    );
}

#[test]
fn test_out_of_band_symmetric_setup() {
    // Test that both sides of an out-of-band init association work correctly
    let config_a = Arc::new(TransportConfig::default());
    let config_b = Arc::new(TransportConfig::default());

    let init_a_bytes = generate_snap_token(&config_a).unwrap();
    let init_b_bytes = generate_snap_token(&config_b).unwrap();

    let init_a = ChunkInit::unmarshal(&init_a_bytes).unwrap();
    let init_b = ChunkInit::unmarshal(&init_b_bytes).unwrap();

    let addr_a: SocketAddr = "192.168.1.1:5000".parse().unwrap();
    let addr_b: SocketAddr = "192.168.1.2:5000".parse().unwrap();

    // Create association A (local=A, remote=B)
    let assoc_a = Association::new_with_out_of_band_init(
        config_a.clone(),
        1200,
        addr_b,
        None,
        init_a.clone(),
        init_b.clone(),
    )
    .expect("Should create association A");

    // Create association B (local=B, remote=A)
    let assoc_b = Association::new_with_out_of_band_init(
        config_b.clone(),
        1200,
        addr_a,
        None,
        init_b.clone(),
        init_a.clone(),
    )
    .expect("Should create association B");

    // Verify both are in ESTABLISHED state
    assert_eq!(assoc_a.state(), AssociationState::Established);
    assert_eq!(assoc_b.state(), AssociationState::Established);

    // Verify verification tags are cross-matched
    assert_eq!(assoc_a.my_verification_tag, assoc_b.peer_verification_tag);
    assert_eq!(assoc_b.my_verification_tag, assoc_a.peer_verification_tag);
}

#[test]
fn test_out_of_band_with_forward_tsn_support() {
    let local_config = Arc::new(TransportConfig::default());
    let remote_config = TransportConfig::default();

    let local_init_bytes = generate_snap_token(&local_config).unwrap();
    let remote_init_bytes = generate_snap_token(&remote_config).unwrap();

    let local_init = ChunkInit::unmarshal(&local_init_bytes).unwrap();
    let remote_init = ChunkInit::unmarshal(&remote_init_bytes).unwrap();

    // Verify supported extensions are present
    let mut has_forward_tsn = false;
    for param in &local_init.params {
        if let Some(ext) = param
            .as_any()
            .downcast_ref::<crate::param::param_supported_extensions::ParamSupportedExtensions>(
        ) {
            for ct in &ext.chunk_types {
                if *ct == crate::chunk::chunk_type::CT_FORWARD_TSN {
                    has_forward_tsn = true;
                }
            }
        }
    }
    assert!(
        has_forward_tsn,
        "Generated INIT should include ForwardTSN support"
    );

    let remote_addr: SocketAddr = "192.168.1.1:5000".parse().unwrap();

    let assoc = Association::new_with_out_of_band_init(
        local_config.clone(),
        1200,
        remote_addr,
        None,
        local_init,
        remote_init,
    )
    .expect("Should create out-of-band init association");

    assert!(
        assoc.use_forward_tsn,
        "Out-of-band init association should have ForwardTSN enabled"
    );
}

#[test]
fn test_out_of_band_initial_tsn_zero_wrap() {
    // Test edge case where initial TSN is 0 (wraps to MAX)
    let config = Arc::new(TransportConfig::default());

    let local_init_bytes = generate_snap_token(&config).unwrap();
    let mut remote_init = ChunkInit::unmarshal(&local_init_bytes).unwrap();

    // Set initial TSN to 0 to test the edge case
    remote_init.initial_tsn = 0;
    remote_init.initiate_tag = 12345;

    // Generate a fresh local init for the association
    let actual_local_init_bytes = generate_snap_token(&config).unwrap();
    let local_init = ChunkInit::unmarshal(&actual_local_init_bytes).unwrap();
    let remote_addr: SocketAddr = "192.168.1.1:5000".parse().unwrap();

    let assoc = Association::new_with_out_of_band_init(
        config.clone(),
        1200,
        remote_addr,
        None,
        local_init,
        remote_init,
    )
    .expect("Should create out-of-band init association");

    // peer_last_tsn should be u32::MAX when initial_tsn is 0
    assert_eq!(
        assoc.peer_last_tsn,
        u32::MAX,
        "peer_last_tsn should wrap to MAX when initial_tsn is 0"
    );
}

#[test]
fn test_out_of_band_rwnd_negotiation() {
    let local_config = Arc::new(TransportConfig::default().with_max_receive_buffer_size(500_000));

    let remote_config = TransportConfig::default().with_max_receive_buffer_size(300_000);

    let local_init_bytes = generate_snap_token(&local_config).unwrap();
    let remote_init_bytes = generate_snap_token(&remote_config).unwrap();

    let local_init = ChunkInit::unmarshal(&local_init_bytes).unwrap();
    let remote_init = ChunkInit::unmarshal(&remote_init_bytes).unwrap();

    let remote_addr: SocketAddr = "192.168.1.1:5000".parse().unwrap();

    let assoc = Association::new_with_out_of_band_init(
        local_config.clone(),
        1200,
        remote_addr,
        None,
        local_init,
        remote_init,
    )
    .expect("Should create out-of-band init association");

    // rwnd should be set to remote's advertised receiver window credit
    assert_eq!(
        assoc.rwnd, 300_000,
        "rwnd should be remote's advertised window"
    );
}

#[test]
fn test_initial_cwnd_small_mtu() {
    // Regression test for #47: a small MTU made 4*MTU < 4380, which previously
    // panicked because clamp(4380, 4*MTU) was called with min > max.
    let max_payload_size = 100;
    let mtu = max_payload_size + COMMON_HEADER_SIZE + DATA_CHUNK_HEADER_SIZE;
    assert!(4 * mtu < 4380, "test must exercise the small-MTU branch");

    let assoc = Association::new(
        None,
        Arc::new(TransportConfig::default()),
        max_payload_size,
        0,
        SocketAddr::from_str("0.0.0.0:0").unwrap(),
        None,
        Instant::now(),
    );

    // RFC 4960 Sec 7.2.1: min(4*MTU, max(2*MTU, 4380)).
    assert_eq!(assoc.cwnd, (4 * mtu).min((2 * mtu).max(4380)));
    assert_eq!(assoc.cwnd, 4 * mtu);
}

fn first_transmit_common_header(a: &mut Association) -> CommonHeader {
    let transmit = a
        .poll_transmit(Instant::now())
        .expect("client association should emit an INIT");

    let raw = match transmit.payload {
        Payload::RawEncode(ref raws) => raws.first().expect("at least one packet").clone(),
        _ => panic!("outbound transmit should encode"),
    };

    Packet::unmarshal(&raw)
        .expect("INIT should unmarshal")
        .common_header
}

#[test]
fn test_client_uses_configured_sctp_ports() {
    let mut a = create_association(
        TransportConfig::default()
            .with_local_port(41234)
            .with_remote_port(9899),
    );

    assert_eq!(41234, a.source_port);
    assert_eq!(9899, a.destination_port);

    let header = first_transmit_common_header(&mut a);
    assert_eq!(41234, header.source_port, "INIT source port on the wire");
    assert_eq!(
        9899, header.destination_port,
        "INIT destination port on the wire"
    );
}

#[test]
fn test_client_defaults_to_well_known_sctp_port() {
    let mut a = create_association(TransportConfig::default());
    assert_eq!(DEFAULT_SCTP_PORT, a.source_port);
    assert_eq!(DEFAULT_SCTP_PORT, a.destination_port);

    let header = first_transmit_common_header(&mut a);
    assert_eq!(DEFAULT_SCTP_PORT, header.source_port);
    assert_eq!(DEFAULT_SCTP_PORT, header.destination_port);
}

#[test]
fn test_out_of_band_init_uses_configured_sctp_ports() {
    let local_init = ChunkInit {
        initiate_tag: 1,
        ..Default::default()
    };
    let remote_init = ChunkInit {
        initiate_tag: 2,
        ..Default::default()
    };
    let a = Association::new_with_out_of_band_init(
        Arc::new(
            TransportConfig::default()
                .with_local_port(6001)
                .with_remote_port(6002),
        ),
        1400,
        SocketAddr::from_str("0.0.0.0:0").unwrap(),
        None,
        local_init,
        remote_init,
    )
    .expect("out-of-band association");

    assert_eq!(6001, a.source_port);
    assert_eq!(6002, a.destination_port);
}

fn receive_capacity_fragment(tsn: u32, first: bool, last: bool) -> ChunkPayloadData {
    ChunkPayloadData {
        tsn,
        stream_identifier: 1,
        beginning_fragment: first,
        ending_fragment: last,
        user_data: Bytes::from(vec![0; 1024]),
        ..Default::default()
    }
}

fn receive_capacity_datagram(a: &mut Association, chunk: ChunkPayloadData) -> Result<()> {
    let packet = a.create_packet(vec![Box::new(chunk)]).marshal()?;
    a.handle_event(AssociationEvent(AssociationEventInner::Datagram(
        Transmit {
            now: Instant::now(),
            remote: a.remote_addr(),
            ecn: None,
            local_ip: None,
            payload: Payload::PartialDecode(crate::packet::PartialDecode::unmarshal(&packet)?),
        },
    )));
    Ok(())
}

#[test]
fn test_receive_capacity_reports_undrainable_message() -> Result<()> {
    for unordered in [false, true] {
        for initial_tsn in [0u32, u32::MAX - 16] {
            let mut a = create_association(
                TransportConfig::default().with_max_receive_buffer_size(32 * 1024),
            );
            a.set_state(AssociationState::Established);
            a.peer_last_tsn = initial_tsn;
            for index in 1..=32 {
                let mut fragment =
                    receive_capacity_fragment(initial_tsn.wrapping_add(index), index == 1, false);
                fragment.unordered = unordered;
                receive_capacity_datagram(&mut a, fragment)?;
                if index < 32 {
                    assert!(!a.is_closed());
                    assert_eq!(a.get_my_receiver_window_credit(), (32 - index) * 1024);
                    assert!(a.stream(1)?.read()?.is_none());
                }
            }
            assert!(a.is_closed());
            assert!(core::iter::from_fn(|| a.poll()).any(|event| matches!(
                event,
                Event::AssociationLost {
                    reason: AssociationError::ReceiveBufferExhausted
                }
            )));
            let packets = a.gather_outbound(Instant::now()).0;
            assert_eq!(packets.len(), 1);
            let packet = crate::packet::PartialDecode::unmarshal(&packets[0])?.finish()?;
            let abort = packet.chunks[0]
                .as_any()
                .downcast_ref::<ChunkAbort>()
                .unwrap();
            assert_eq!(abort.error_causes[0].code, crate::chunk::OUT_OF_RESOURCE);
            // Closing actually releases storage, rather than inventing credit.
            assert_eq!(a.get_my_receiver_window_credit(), 32 * 1024);
        }
    }
    Ok(())
}

#[test]
fn test_receive_capacity_zero_window_preserves_backpressure() -> Result<()> {
    let mut a =
        create_association(TransportConfig::default().with_max_receive_buffer_size(32 * 1024));
    a.set_state(AssociationState::Established);
    a.peer_last_tsn = 0;
    for tsn in 1..=32 {
        a.handle_data(&receive_capacity_fragment(tsn, tsn == 1, tsn == 32))?;
    }
    assert_eq!(a.get_my_receiver_window_credit(), 0);
    a.ack_state = AckState::Immediate;
    let packets = a.gather_outbound_sack_packets(vec![]);
    let packet = crate::packet::PartialDecode::unmarshal(&packets[0])?.finish()?;
    let sack = packet.chunks[0]
        .as_any()
        .downcast_ref::<ChunkSelectiveAck>()
        .unwrap();
    assert_eq!(sack.advertised_receiver_window_credit, 0);
    assert_eq!(sack.cumulative_tsn_ack, 32);
    let mut next = receive_capacity_fragment(33, true, true);
    next.stream_identifier = 2;
    for _ in 0..3 {
        a.handle_data(&next)?;
        assert_eq!(a.peer_last_tsn, 32);
        assert_eq!(a.get_my_receiver_window_credit(), 0);
        assert!(!a.is_closed());
    }
    assert!(a.stream(1)?.read()?.is_some());
    assert_eq!(a.get_my_receiver_window_credit(), 32 * 1024);
    a.handle_data(&next)?;
    assert!(a.stream(2)?.read()?.is_some());
    assert_eq!(a.get_my_receiver_window_credit(), 32 * 1024);
    Ok(())
}

#[test]
fn test_receive_capacity_gap_fill_and_duplicates() -> Result<()> {
    let mut a =
        create_association(TransportConfig::default().with_max_receive_buffer_size(32 * 1024));
    a.peer_last_tsn = u32::MAX - 16;
    let initial_tsn = a.peer_last_tsn;
    // Lose the beginning fragment and reorder the ending fragment. Accepted
    // duplicates do not consume extra storage or turn gap recovery into failure.
    // The message is one window long, so there is still room for the lost
    // fragment when it arrives.
    for index in (2..=32).rev() {
        let chunk = receive_capacity_fragment(initial_tsn.wrapping_add(index), false, index == 32);
        a.handle_data(&chunk)?;
        let credit = a.get_my_receiver_window_credit();
        a.handle_data(&chunk)?;
        assert_eq!(a.get_my_receiver_window_credit(), credit);
    }
    assert_eq!(a.get_my_receiver_window_credit(), 1024);
    a.handle_data(&receive_capacity_fragment(
        initial_tsn.wrapping_add(1),
        true,
        false,
    ))?;
    assert_eq!(a.peer_last_tsn, initial_tsn.wrapping_add(32));
    assert_eq!(a.get_my_receiver_window_credit(), 0);
    assert!(a.stream(1)?.read()?.is_some());
    assert_eq!(a.get_my_receiver_window_credit(), 32 * 1024);
    Ok(())
}

#[test]
fn test_receive_capacity_shared_by_incomplete_streams() -> Result<()> {
    let mut a =
        create_association(TransportConfig::default().with_max_receive_buffer_size(32 * 1024));
    a.set_state(AssociationState::Established);
    a.peer_last_tsn = 0;
    for tsn in 1..=32 {
        let mut chunk = receive_capacity_fragment(tsn, tsn <= 2, false);
        chunk.stream_identifier = (tsn % 2) as u16;
        chunk.unordered = true;
        receive_capacity_datagram(&mut a, chunk)?;
    }
    assert!(a.is_closed());
    assert!(core::iter::from_fn(|| a.poll()).any(|event| matches!(
        event,
        Event::AssociationLost {
            reason: AssociationError::ReceiveBufferExhausted
        }
    )));
    Ok(())
}

#[test]
fn test_receive_capacity_counts_retiring_and_deferred_data() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    a.max_receive_buffer_size = 32 * 1024;
    a.max_receive_message_size = 64 * 1024;
    let mut successor = receive_capacity_fragment(2, true, false);
    successor.user_data = Bytes::from(vec![0; 32 * 1024 - 3]);
    a.handle_data(&successor)?;
    assert_eq!(a.get_my_receiver_window_credit(), 0);
    assert!(!a.deferred_reset_data.is_empty());
    assert!(!a.is_closed());
    // Reading the retiring generation releases only its three bytes. Moving
    // the successor out of deferred storage must not create additional credit.
    assert!(a.stream(1)?.read()?.is_some());
    assert_eq!(a.get_my_receiver_window_credit(), 3);
    assert!(a.deferred_reset_data.is_empty());
    assert!(a.stream(1)?.read()?.is_none());
    let mut tail = receive_capacity_fragment(3, false, false);
    tail.user_data = Bytes::from_static(b"new");
    assert_eq!(
        a.handle_data(&tail).unwrap_err(),
        Error::ErrReceiveBufferExhausted
    );
    assert_eq!(a.get_my_receiver_window_credit(), 0);
    Ok(())
}

#[test]
fn test_receive_capacity_detected_after_reading_last_complete_message() -> Result<()> {
    let mut a =
        create_association(TransportConfig::default().with_max_receive_buffer_size(32 * 1024));
    a.set_state(AssociationState::Established);
    a.peer_last_tsn = 0;
    let mut complete = receive_capacity_fragment(1, true, true);
    complete.payload_type = PayloadProtocolIdentifier::Binary;
    complete.user_data = Bytes::from_static(b"old");
    a.handle_data(&complete)?;
    for tsn in 2..=33 {
        let mut partial = receive_capacity_fragment(tsn, tsn == 2, false);
        partial.stream_identifier = 2;
        a.handle_data(&partial)?;
    }
    assert_eq!(a.get_my_receiver_window_credit(), 0);
    assert!(!a.is_closed());
    assert!(a.stream(1)?.read()?.is_some());
    assert!(a.is_closed());
    let events: Vec<_> = core::iter::from_fn(|| a.poll()).collect();
    let final_stats = events
        .iter()
        .find_map(|event| match event {
            Event::DataChannelStatsFinal(stats) if stats.stream_identifier == 1 => Some(stats),
            _ => None,
        })
        .expect("receive-capacity closure preserves final stats");
    assert_eq!(
        (final_stats.messages_received, final_stats.bytes_received),
        (1, 3)
    );
    assert!(events.iter().any(|event| matches!(
        event,
        Event::AssociationLost {
            reason: AssociationError::ReceiveBufferExhausted
        }
    )));
    Ok(())
}

#[test]
fn test_receive_capacity_reports_exhaustion_after_forward_tsn_gap_closure() -> Result<()> {
    let mut a =
        create_association(TransportConfig::default().with_max_receive_buffer_size(32 * 1024));
    a.set_state(AssociationState::Established);
    a.use_forward_tsn = true;
    a.peer_last_tsn = 0;
    // TSN 1 is an abandoned message on stream 2. Stream 1's reliable message
    // fills the receive budget while that missing TSN keeps the gap queue alive.
    for tsn in 2..=33 {
        receive_capacity_datagram(&mut a, receive_capacity_fragment(tsn, tsn == 2, false))?;
    }
    assert!(!a.is_closed());
    assert_eq!(a.get_my_receiver_window_credit(), 0);
    assert!(a.stream(1)?.read()?.is_none());
    let forward = ChunkForwardTsn {
        new_cumulative_tsn: 1,
        streams: vec![ChunkForwardTsnStream {
            identifier: 2,
            sequence: 0,
        }],
    };
    let packet = a.create_packet(vec![Box::new(forward)]).marshal()?;
    a.handle_event(AssociationEvent(AssociationEventInner::Datagram(
        Transmit {
            now: Instant::now(),
            remote: a.remote_addr(),
            ecn: None,
            local_ip: None,
            payload: Payload::PartialDecode(crate::packet::PartialDecode::unmarshal(&packet)?),
        },
    )));
    assert!(
        a.is_closed(),
        "FORWARD-TSN must reject the now-undrainable receive buffer"
    );
    assert!(core::iter::from_fn(|| a.poll()).any(|event| matches!(
        event,
        Event::AssociationLost {
            reason: AssociationError::ReceiveBufferExhausted
        }
    )));
    Ok(())
}

#[test]
fn test_receive_capacity_stopped_stream_cannot_supply_backpressure() -> Result<()> {
    let mut a =
        create_association(TransportConfig::default().with_max_receive_buffer_size(32 * 1024));
    a.set_state(AssociationState::Established);
    a.peer_last_tsn = 0;
    receive_capacity_datagram(&mut a, receive_capacity_fragment(1, true, true))?;
    a.stream(1)?.stop()?;
    assert_eq!(a.stream(1)?.read().unwrap_err(), Error::ErrStreamClosed);
    // A completed message on the stopped read half cannot release storage via
    // the public API. The independent reliable message fills the remaining
    // receive budget, and its ending fragment would be a new highest TSN.
    for tsn in 2..=32 {
        let mut chunk = receive_capacity_fragment(tsn, tsn == 2, false);
        chunk.stream_identifier = 2;
        receive_capacity_datagram(&mut a, chunk)?;
    }
    if !a.is_closed() {
        assert_eq!(a.get_my_receiver_window_credit(), 0);
        assert!(a.stream(2)?.read()?.is_none());
        // The peer can have assigned its last TSN to the ending fragment
        // before answering the reset. That reset cannot free the stopped
        // stream until this new highest TSN is received.
        let mut replies = vec![];
        a.reset_streams_if_any(
            &ParamOutgoingResetRequest {
                reconfig_request_sequence_number: 1,
                reconfig_response_sequence_number: 0,
                sender_last_tsn: 33,
                stream_identifiers: vec![1],
            },
            true,
            &mut replies,
        )?;
        let mut ending = receive_capacity_fragment(33, false, true);
        ending.stream_identifier = 2;
        for _ in 0..3 {
            receive_capacity_datagram(&mut a, ending.clone())?;
            assert_eq!(a.peer_last_tsn, 32);
            assert_eq!(a.get_my_receiver_window_credit(), 0);
        }
    }
    assert!(
        a.is_closed(),
        "a stopped read half cannot make receive storage drainable"
    );
    assert!(core::iter::from_fn(|| a.poll()).any(|event| matches!(
        event,
        Event::AssociationLost {
            reason: AssociationError::ReceiveBufferExhausted
        }
    )));
    Ok(())
}

#[test]
fn test_receive_capacity_detected_when_last_readable_stream_stops() -> Result<()> {
    let mut a =
        create_association(TransportConfig::default().with_max_receive_buffer_size(32 * 1024));
    a.set_state(AssociationState::Established);
    a.peer_last_tsn = 0;
    receive_capacity_datagram(&mut a, receive_capacity_fragment(1, true, true))?;
    for tsn in 2..=32 {
        let mut chunk = receive_capacity_fragment(tsn, tsn == 2, false);
        chunk.stream_identifier = 2;
        receive_capacity_datagram(&mut a, chunk)?;
    }
    assert!(!a.is_closed());
    assert_eq!(a.get_my_receiver_window_credit(), 0);
    a.stream(1)?.stop()?;
    assert!(
        a.is_closed(),
        "stop must detect storage the API can no longer drain"
    );
    assert!(core::iter::from_fn(|| a.poll()).any(|event| matches!(
        event,
        Event::AssociationLost {
            reason: AssociationError::ReceiveBufferExhausted
        }
    )));
    Ok(())
}

const GAP_WINDOW: u32 = 32 * 1024;
const GAP_CHUNK: usize = 1024;
/// The window plus the one chunk that crosses it.
const GAP_BOUND: usize = GAP_WINDOW as usize + GAP_CHUNK;

/// The farthest TSN the receiver accepts.
const GAP_FAR_TSN: u32 = u16::MAX as u32;

#[test]
fn test_receive_capacity_open_gap_does_not_lift_receive_window() -> Result<()> {
    for unordered in [false, true] {
        let mut a = receive_capacity_gap_association();
        receive_capacity_open_far_gap(&mut a)?;
        // TSN 1 never arrives. Each chunk starts a message that never ends.
        let mut most_held = 0;
        for index in 0..1000u32 {
            let chunk = receive_capacity_partial(2 + index, index as u16, unordered);
            receive_capacity_datagram(&mut a, chunk)?;
            let held = receive_capacity_bytes_held(&a);
            assert!(
                held <= GAP_BOUND,
                "RFC 9260 section 6.2: {held} bytes held against a {GAP_WINDOW}-byte \
                 window (unordered={unordered})"
            );
            most_held = most_held.max(held);
            if a.is_closed() {
                break;
            }
        }
        // Nothing was stored once the buffer was full. TSN 1 could still make
        // room, so the association waits for it.
        assert_eq!(
            most_held,
            1 + 32 * GAP_CHUNK,
            "a full buffer drops a gap fill"
        );
        assert!(!a.is_closed());

        // TSN 1 arrives and the two highest TSNs are given up for it. The
        // buffer is still full of DATA nobody can read, and now no gap is
        // left, so the association ends.
        let mut first = receive_capacity_partial(1, 0, unordered);
        first.stream_identifier = 2;
        receive_capacity_datagram(&mut a, first)?;
        assert_receive_capacity_gave_up(&mut a)?;
    }
    Ok(())
}

fn receive_capacity_gap_association() -> Association {
    let mut a =
        create_association(TransportConfig::default().with_max_receive_buffer_size(GAP_WINDOW));
    a.set_state(AssociationState::Established);
    a.peer_last_tsn = 0;
    a
}

/// One chunk with a TSN far ahead. Every later chunk then fills a gap.
fn receive_capacity_open_far_gap(a: &mut Association) -> Result<()> {
    receive_capacity_datagram(
        a,
        ChunkPayloadData {
            tsn: GAP_FAR_TSN,
            stream_identifier: 0,
            beginning_fragment: true,
            user_data: Bytes::from_static(b"x"),
            ..Default::default()
        },
    )
}

/// The first fragment of a message that never completes.
fn receive_capacity_partial(tsn: u32, ssn: u16, unordered: bool) -> ChunkPayloadData {
    ChunkPayloadData {
        stream_sequence_number: ssn,
        unordered,
        ..receive_capacity_fragment(tsn, true, false)
    }
}

/// Unread bytes the association holds.
fn receive_capacity_bytes_held(a: &Association) -> usize {
    a.streams
        .values()
        .map(StreamState::get_num_bytes_in_reassembly_queue)
        .sum::<usize>()
        + a.deferred_reset_data
            .values()
            .map(|chunk| chunk.user_data.len())
            .sum::<usize>()
}

/// The association ended with an Out of Resource ABORT.
fn assert_receive_capacity_gave_up(a: &mut Association) -> Result<()> {
    assert!(a.is_closed());
    assert!(core::iter::from_fn(|| a.poll()).any(|event| matches!(
        event,
        Event::AssociationLost {
            reason: AssociationError::ReceiveBufferExhausted
        }
    )));
    let packets = a.gather_outbound(Instant::now()).0;
    assert_eq!(packets.len(), 1);
    let packet = crate::packet::PartialDecode::unmarshal(&packets[0])?.finish()?;
    let abort = packet.chunks[0]
        .as_any()
        .downcast_ref::<ChunkAbort>()
        .expect("RFC 9260 section 3.3.10.4: Out of Resource travels in an ABORT");
    assert_eq!(abort.error_causes[0].code, crate::chunk::OUT_OF_RESOURCE);
    Ok(())
}

#[test]
fn test_receive_capacity_next_cumulative_tsn_does_not_lift_receive_window() -> Result<()> {
    for unordered in [false, true] {
        let mut a = receive_capacity_gap_association();
        receive_capacity_open_far_gap(&mut a)?;
        // The chunks arrive in order, but no message ever completes.
        let mut most_held = 0;
        for tsn in 1..=1000u32 {
            let chunk = receive_capacity_partial(tsn, tsn as u16, unordered);
            receive_capacity_datagram(&mut a, chunk)?;
            let held = receive_capacity_bytes_held(&a);
            assert!(
                held <= GAP_BOUND,
                "RFC 9260 section 6.2: {held} bytes held against a {GAP_WINDOW}-byte \
                 window (unordered={unordered})"
            );
            most_held = most_held.max(held);
            if a.is_closed() {
                break;
            }
        }
        assert_eq!(
            most_held,
            1 + 32 * GAP_CHUNK,
            "a full buffer drops the next chunk in order too"
        );
        assert_eq!(a.peer_last_tsn, 32);
        assert_receive_capacity_gave_up(&mut a)?;
    }
    Ok(())
}

#[test]
fn test_receive_capacity_zero_window_gap_fill_waits_for_a_read() -> Result<()> {
    let mut a = receive_capacity_gap_association();
    receive_capacity_open_far_gap(&mut a)?;
    // TSN 1 is a complete, unread message. TSN 2..=32 fill the buffer with
    // messages that never complete.
    let mut complete = receive_capacity_fragment(1, true, true);
    complete.stream_identifier = 2;
    receive_capacity_datagram(&mut a, complete)?;
    for tsn in 2..=32 {
        receive_capacity_datagram(&mut a, receive_capacity_partial(tsn, tsn as u16, false))?;
    }
    assert_eq!(a.peer_last_tsn, 32);
    assert_eq!(a.get_my_receiver_window_credit(), 0);
    assert_eq!(receive_capacity_bytes_held(&a), 1 + 32 * GAP_CHUNK);

    // The buffer is full, so the next chunk is dropped and the peer is told.
    a.ack_state = AckState::Idle;
    receive_capacity_datagram(&mut a, receive_capacity_partial(33, 33, false))?;
    assert!(!a.is_closed());
    assert_eq!(a.peer_last_tsn, 32, "a full buffer drops a gap fill");
    assert_eq!(
        a.ack_state,
        AckState::Immediate,
        "RFC 9260 section 6.2: a dropped chunk MUST be answered with a SACK \
         right away"
    );
    assert_eq!(
        receive_capacity_sack(&mut a)?,
        (32, 0, vec![(65503, 65503)]),
        "RFC 9260 section 6.2: a dropped chunk MUST NOT appear in the SACK"
    );

    // A read makes room, and the same chunk is then accepted.
    assert!(a.stream(2)?.read()?.is_some());
    assert_eq!(a.get_my_receiver_window_credit(), GAP_CHUNK as u32 - 1);
    receive_capacity_datagram(&mut a, receive_capacity_partial(33, 33, false))?;
    assert_eq!(a.peer_last_tsn, 33);
    assert_eq!(receive_capacity_bytes_held(&a), 1 + 32 * GAP_CHUNK);

    // The buffer is full again, and this time nothing in it can be read.
    // The next refused chunk ends the association.
    assert!(!a.is_closed());
    receive_capacity_datagram(&mut a, receive_capacity_partial(34, 34, false))?;
    assert_eq!(a.peer_last_tsn, 33);
    assert_receive_capacity_gave_up(&mut a)
}

/// (cumulative TSN ack, a_rwnd, gap ack blocks as start and end offsets)
type SackSummary = (u32, u32, Vec<(u16, u16)>);

/// The SACK the association would send now.
fn receive_capacity_sack(a: &mut Association) -> Result<SackSummary> {
    a.ack_state = AckState::Immediate;
    let packets = a.gather_outbound_sack_packets(vec![]);
    let packet = crate::packet::PartialDecode::unmarshal(&packets[0])?.finish()?;
    let sack = packet.chunks[0]
        .as_any()
        .downcast_ref::<ChunkSelectiveAck>()
        .unwrap();
    Ok((
        sack.cumulative_tsn_ack,
        sack.advertised_receiver_window_credit,
        sack.gap_ack_blocks
            .iter()
            .map(|block| (block.start, block.end))
            .collect(),
    ))
}

#[test]
fn test_receive_capacity_open_gap_does_not_lift_window_for_deferred_reset_data() -> Result<()> {
    let mut a = receive_capacity_gap_association();
    assert!(
        a.create_stream(1, false, PayloadProtocolIdentifier::Binary)
            .is_some()
    );
    // TSN 1 never arrives, so the reset stays pending and later DATA on
    // stream 1 is held aside.
    let request: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: 7,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn: 1,
        stream_identifiers: vec![1],
    });
    a.handle_reconfig_param(&request, &mut vec![])?;
    assert!(a.reconfig_requests.contains_key(&7));
    receive_capacity_open_far_gap(&mut a)?;
    let mut most_deferred = 0;
    for index in 0..200u32 {
        receive_capacity_datagram(
            &mut a,
            receive_capacity_partial(2 + index, index as u16, false),
        )?;
        let held = receive_capacity_bytes_held(&a);
        assert!(
            held <= GAP_BOUND,
            "RFC 9260 section 6.2: {held} bytes held against a {GAP_WINDOW}-byte window"
        );
        most_deferred = most_deferred.max(a.deferred_reset_data.len());
        if a.is_closed() {
            break;
        }
    }
    assert_eq!(most_deferred, 32);
    assert!(!a.is_closed());

    // TSN 1 arrives as a complete message. The two highest TSNs are given up
    // for it, one of them held aside behind the reset.
    let mut first = receive_capacity_fragment(1, true, true);
    first.stream_identifier = 2;
    receive_capacity_datagram(&mut a, first)?;
    assert!(!a.is_closed());
    assert_eq!(a.peer_last_tsn, 32);
    assert!(receive_capacity_bytes_held(&a) <= GAP_BOUND);
    assert_eq!(
        receive_capacity_sack(&mut a)?,
        (32, 0, vec![]),
        "RFC 9260 section 6.2: a dropped chunk MUST NOT appear in the SACK"
    );
    Ok(())
}

#[test]
fn test_receive_capacity_loss_within_window_recovers_without_zero_window_exception() -> Result<()> {
    let mut a = receive_capacity_gap_association();
    // The peer sends one window of data, TSN 1..=32, and stops. TSN 1 and 3
    // are lost.
    let message = |tsn: u32| ChunkPayloadData {
        stream_sequence_number: (tsn - 1) as u16,
        ..receive_capacity_fragment(tsn, true, true)
    };
    for tsn in (2..=32).filter(|tsn| *tsn != 3) {
        receive_capacity_datagram(&mut a, message(tsn))?;
    }
    // The room for the two lost chunks is still free.
    assert!(a.stream(1)?.read()?.is_none());
    assert_eq!(a.get_my_receiver_window_credit(), 2 * GAP_CHUNK as u32);
    assert_eq!(
        receive_capacity_sack(&mut a)?,
        (0, 2 * GAP_CHUNK as u32, vec![(2, 2), (4, 32)])
    );

    // Both arrive later, out of order, and both fit.
    receive_capacity_datagram(&mut a, message(3))?;
    assert_eq!(a.peer_last_tsn, 0);
    receive_capacity_datagram(&mut a, message(1))?;
    assert_eq!(a.peer_last_tsn, 32);
    assert!(!a.is_closed());
    assert_eq!(receive_capacity_sack(&mut a)?, (32, 0, vec![]));

    for _ in 1..=32 {
        assert!(a.stream(1)?.read()?.is_some());
    }
    assert!(a.stream(1)?.read()?.is_none());
    assert_eq!(a.get_my_receiver_window_credit(), GAP_WINDOW);
    Ok(())
}

#[test]
fn test_receive_capacity_zero_window_drops_gap_fill_until_read() -> Result<()> {
    let mut a = receive_capacity_gap_association();
    // The peer sends more than the window. TSN 2 and 4..=34 fill the buffer
    // while TSN 1 and 3 are still missing.
    let message = |tsn: u32| ChunkPayloadData {
        unordered: true,
        ..receive_capacity_fragment(tsn, true, true)
    };
    for tsn in (2..=34).filter(|tsn| *tsn != 3) {
        receive_capacity_datagram(&mut a, message(tsn))?;
    }
    assert_eq!(a.get_my_receiver_window_credit(), 0);

    // The buffer is full, so both gap fills are dropped.
    for tsn in [3, 1] {
        a.ack_state = AckState::Idle;
        receive_capacity_datagram(&mut a, message(tsn))?;
        assert!(!a.is_closed());
        assert_eq!(a.peer_last_tsn, 0);
        assert_eq!(
            receive_capacity_bytes_held(&a),
            GAP_WINDOW as usize,
            "a full buffer drops a gap fill"
        );
        assert_eq!(
            a.ack_state,
            AckState::Immediate,
            "RFC 9260 section 6.2: a dropped chunk MUST be answered with a SACK \
             right away"
        );
        assert_eq!(
            receive_capacity_sack(&mut a)?,
            (0, 0, vec![(2, 2), (4, 34)]),
            "RFC 9260 section 6.2: a dropped chunk MUST NOT appear in the SACK"
        );
    }

    // Each read makes room for one of them.
    assert!(a.stream(1)?.read()?.is_some());
    receive_capacity_datagram(&mut a, message(1))?;
    assert_eq!(a.peer_last_tsn, 2);
    assert!(a.stream(1)?.read()?.is_some());
    receive_capacity_datagram(&mut a, message(3))?;
    assert_eq!(a.peer_last_tsn, 34);
    assert_eq!(receive_capacity_sack(&mut a)?, (34, 0, vec![]));
    Ok(())
}

#[test]
fn test_receive_capacity_zero_window_drop_is_sacked_immediately() -> Result<()> {
    let mut a = receive_capacity_gap_association();
    for tsn in 1..=32 {
        receive_capacity_datagram(&mut a, receive_capacity_fragment(tsn, tsn == 1, tsn == 32))?;
    }
    assert_eq!(a.get_my_receiver_window_credit(), 0);
    // No gap is open. TSN 33 is new data.
    a.ack_state = AckState::Idle;
    let mut next = receive_capacity_fragment(33, true, true);
    next.stream_identifier = 2;
    receive_capacity_datagram(&mut a, next)?;
    assert_eq!(a.peer_last_tsn, 32);
    assert_eq!(
        a.ack_state,
        AckState::Immediate,
        "RFC 9260 section 6.2: a dropped chunk MUST be answered with a SACK \
         right away"
    );
    assert_eq!(receive_capacity_sack(&mut a)?, (32, 0, vec![]));
    Ok(())
}

#[test]
fn test_receive_capacity_delivered_data_is_not_retained_above_gap() -> Result<()> {
    let mut a = receive_capacity_gap_association();
    // TSN 1 never arrives. Every later message is read at once, so the buffer
    // stays empty.
    for tsn in 2..=201 {
        let mut chunk = receive_capacity_fragment(tsn, true, true);
        chunk.unordered = true;
        receive_capacity_datagram(&mut a, chunk)?;
        assert!(a.stream(1)?.read()?.is_some());
        assert_eq!(a.get_my_receiver_window_credit(), GAP_WINDOW);
    }
    assert_eq!(a.peer_last_tsn, 0);
    assert_eq!(a.payload_queue.len(), 200);
    assert_eq!(
        a.payload_queue.get_num_bytes(),
        0,
        "data the application already read must not stay in memory while a gap is open"
    );
    Ok(())
}

#[test]
fn test_receive_capacity_tsn_too_far_ahead_is_dropped() -> Result<()> {
    let mut a = receive_capacity_gap_association();
    let message = |tsn: u32| ChunkPayloadData {
        unordered: true,
        ..receive_capacity_fragment(tsn, true, true)
    };

    // One past the farthest TSN a SACK can acknowledge.
    a.ack_state = AckState::Idle;
    receive_capacity_datagram(&mut a, message(GAP_FAR_TSN + 1))?;
    assert_eq!(a.payload_queue.len(), 0);
    assert_eq!(receive_capacity_bytes_held(&a), 0);
    assert_eq!(a.ack_state, AckState::Immediate);
    assert_eq!(
        receive_capacity_sack(&mut a)?,
        (0, GAP_WINDOW, vec![]),
        "RFC 9260 section 6.2: a dropped chunk MUST NOT appear in the SACK"
    );

    // The farthest one is accepted and acknowledged.
    receive_capacity_datagram(&mut a, message(GAP_FAR_TSN))?;
    assert_eq!(a.payload_queue.len(), 1);
    assert_eq!(
        receive_capacity_sack(&mut a)?,
        (0, GAP_WINDOW - GAP_CHUNK as u32, vec![(65535, 65535)])
    );
    Ok(())
}

#[test]
fn test_receive_capacity_remembered_tsns_are_bounded_above_a_gap() -> Result<()> {
    let mut a = receive_capacity_gap_association();
    // TSN 1 never arrives. Every later message is read at once, so the buffer
    // stays empty and only the list of received TSNs can grow.
    let message = |tsn: u32| ChunkPayloadData {
        unordered: true,
        ..receive_capacity_fragment(tsn, true, true)
    };
    for tsn in 2..=70_000 {
        a.handle_data(&message(tsn))?;
        while a.stream(1)?.read()?.is_some() {}
    }
    assert_eq!(a.peer_last_tsn, 0);
    assert_eq!(
        a.payload_queue.len(),
        GAP_FAR_TSN as usize - 1,
        "TSNs too far ahead of the gap must not be remembered"
    );

    // The missing chunk still gets in and closes the gap.
    a.handle_data(&message(1))?;
    assert_eq!(a.peer_last_tsn, GAP_FAR_TSN);
    assert_eq!(a.payload_queue.len(), 0);
    a.handle_data(&message(GAP_FAR_TSN + 1))?;
    assert_eq!(a.peer_last_tsn, GAP_FAR_TSN + 1);
    Ok(())
}

#[test]
fn test_receive_capacity_chunk_count_closes_the_window() -> Result<()> {
    // One byte per chunk. The bytes alone never fill a 1 MiB window.
    let mut a = create_association(TransportConfig::default());
    a.set_state(AssociationState::Established);
    a.peer_last_tsn = 0;
    let window = a.max_receive_buffer_size;

    // TSN 1 is a complete message the application has not read yet.
    let mut complete = receive_capacity_fragment(1, true, true);
    complete.stream_identifier = 1000;
    a.handle_data(&complete)?;

    // The rest start messages that never complete, spread over streams.
    let partial = |tsn: u32| ChunkPayloadData {
        tsn,
        stream_identifier: (tsn % 256) as u16,
        beginning_fragment: true,
        user_data: Bytes::from_static(&[0]),
        ..Default::default()
    };
    let cap = MAX_RECEIVE_CHUNKS as u32;
    for tsn in 2..=cap {
        assert!(a.get_my_receiver_window_credit() > 0);
        if tsn == cap / 2 + 1 {
            assert_eq!(
                a.get_my_receiver_window_credit(),
                window / 2,
                "half the chunk count used must advertise half the window"
            );
        }
        a.handle_data(&partial(tsn))?;
    }
    assert_eq!(a.peer_last_tsn, cap);
    assert!(receive_capacity_bytes_held(&a) < window as usize);
    assert_eq!(
        receive_capacity_sack(&mut a)?,
        (cap, 0, vec![]),
        "a full chunk count must close the advertised window"
    );

    // The buffer is full, so the next chunk is dropped and the peer is told.
    a.ack_state = AckState::Idle;
    receive_capacity_datagram(&mut a, partial(cap + 1))?;
    assert!(!a.is_closed());
    assert_eq!(a.peer_last_tsn, cap, "a full chunk count drops new DATA");
    assert_eq!(
        a.ack_state,
        AckState::Immediate,
        "RFC 9260 section 6.2: a dropped chunk MUST be answered with a SACK \
         right away"
    );

    // A read makes room, and the same chunk is then accepted.
    assert!(a.stream(1000)?.read()?.is_some());
    assert!(a.get_my_receiver_window_credit() > 0);
    receive_capacity_datagram(&mut a, partial(cap + 1))?;
    assert_eq!(a.peer_last_tsn, cap + 1);

    // Full again with nothing readable, so the association ends.
    assert!(a.is_closed());
    assert!(core::iter::from_fn(|| a.poll()).any(|event| matches!(
        event,
        Event::AssociationLost {
            reason: AssociationError::ReceiveBufferExhausted
        }
    )));
    Ok(())
}

#[test]
fn test_receive_capacity_next_tsn_evicts_the_highest_tsn_held() -> Result<()> {
    let mut a = receive_capacity_gap_association();
    // TSN 1 is lost. TSN 2..=33 are ordered messages that wait behind it,
    // and they fill the buffer.
    for tsn in 2..=33 {
        receive_capacity_datagram(&mut a, receive_capacity_ordered(tsn, GAP_CHUNK))?;
    }
    assert!(a.stream(1)?.read()?.is_none());
    assert_eq!(receive_capacity_sack(&mut a)?, (0, 0, vec![(2, 33)]));

    // TSN 1 arrives. Nothing can be read, so TSN 33 is given up for it.
    a.ack_state = AckState::Idle;
    receive_capacity_datagram(&mut a, receive_capacity_ordered(1, GAP_CHUNK))?;
    assert!(!a.is_closed());
    assert_eq!(a.peer_last_tsn, 32);
    assert_eq!(
        receive_capacity_bytes_held(&a),
        GAP_WINDOW as usize,
        "the chunk takes no more room than was freed for it"
    );
    assert_eq!(
        a.ack_state,
        AckState::Immediate,
        "RFC 9260 section 6.2: a dropped chunk MUST be answered with a SACK \
         right away"
    );
    assert_eq!(
        receive_capacity_sack(&mut a)?,
        (32, 0, vec![]),
        "RFC 9260 section 6.2: a dropped chunk MUST NOT appear in the SACK"
    );

    // The application can read again, and TSN 33 is accepted when the peer
    // sends it again.
    for _ in 1..=32 {
        assert!(a.stream(1)?.read()?.is_some());
    }
    assert!(a.stream(1)?.read()?.is_none());
    receive_capacity_datagram(&mut a, receive_capacity_ordered(33, GAP_CHUNK))?;
    assert_eq!(a.peer_last_tsn, 33);
    assert!(a.stream(1)?.read()?.is_some());
    Ok(())
}

/// A complete ordered message on stream 1. TSN n carries SSN n - 1.
fn receive_capacity_ordered(tsn: u32, size: usize) -> ChunkPayloadData {
    ChunkPayloadData {
        stream_sequence_number: (tsn - 1) as u16,
        user_data: Bytes::from(vec![0; size]),
        ..receive_capacity_fragment(tsn, true, true)
    }
}

#[test]
fn test_receive_capacity_sender_retransmits_evicted_gap_ack() -> Result<()> {
    let now = Instant::now();
    let mut sender = association_with_inflight_data(0, now);
    let mut receiver = receive_capacity_gap_association();
    receiver.max_receive_buffer_size = 14; // Two seven-byte messages.
    let first = sender.outbound_queue.get(1).expect("TSN 1").clone();
    for tsn in [2, 3] {
        let data = sender.outbound_queue.get(tsn).expect("in flight").clone();
        receive_capacity_datagram(&mut receiver, data)?;
    }
    let sack = receiver.create_selective_ack_chunk();
    assert_eq!(sack.gap_ack_blocks[0].end, 3);
    sender.handle_sack(&sack, now)?;

    // Filling the gap evicts TSN 3, which the first SACK had reported.
    receive_capacity_datagram(&mut receiver, first)?;
    let sack = receiver.create_selective_ack_chunk();
    assert_eq!(sack.cumulative_tsn_ack, 2);
    assert!(sack.gap_ack_blocks.is_empty());
    sender.handle_sack(&sack, now)?;

    // Reopen the receive window and let the retransmission timer fire.
    assert!(receiver.stream(1)?.read()?.is_some());
    sender.handle_sack(&receiver.create_selective_ack_chunk(), now)?;
    let deadline = sender.timers.get(Timer::T3RTX).expect("TSN 3 pending");
    sender.handle_timeout(deadline);
    let packets = sender.get_data_packets_to_retransmit(deadline);
    assert_eq!(packets.len(), 1);
    assert_retransmitted_packet(&packets[0], &[3]);
    Ok(())
}

#[test]
fn test_receive_capacity_eviction_frees_at_least_what_it_admits() -> Result<()> {
    let mut a = receive_capacity_gap_association();
    // TSN 1 is lost. The buffer fills with 31 large messages, then four small
    // ones at the highest TSNs.
    for tsn in 2..=32 {
        receive_capacity_datagram(&mut a, receive_capacity_ordered(tsn, GAP_CHUNK))?;
    }
    for tsn in 33..=36 {
        receive_capacity_datagram(&mut a, receive_capacity_ordered(tsn, GAP_CHUNK / 4))?;
    }
    assert_eq!(a.get_my_receiver_window_credit(), 0);
    assert_eq!(receive_capacity_bytes_held(&a), GAP_WINDOW as usize);

    // TSN 1 is a large message, so all four small ones are given up for it.
    receive_capacity_datagram(&mut a, receive_capacity_ordered(1, GAP_CHUNK))?;
    assert!(!a.is_closed());
    assert_eq!(a.peer_last_tsn, 32);
    assert_eq!(receive_capacity_bytes_held(&a), GAP_WINDOW as usize);
    assert_eq!(receive_capacity_sack(&mut a)?, (32, 0, vec![]));
    Ok(())
}

#[test]
fn test_receive_capacity_eviction_skips_data_already_read() -> Result<()> {
    let mut a = receive_capacity_gap_association();
    // TSN 34 and 35 are messages on another stream. The application reads
    // them at once, so only their TSNs are remembered.
    for tsn in 34..=35 {
        let mut chunk = receive_capacity_fragment(tsn, true, true);
        chunk.stream_identifier = 2;
        chunk.unordered = true;
        receive_capacity_datagram(&mut a, chunk)?;
        assert!(a.stream(2)?.read()?.is_some());
    }
    // TSN 1 is lost. TSN 2..=33 wait behind it and fill the buffer.
    for tsn in 2..=33 {
        receive_capacity_datagram(&mut a, receive_capacity_ordered(tsn, GAP_CHUNK))?;
    }
    assert_eq!(receive_capacity_sack(&mut a)?, (0, 0, vec![(2, 35)]));

    // TSN 34 and 35 cannot be given up, the application has them. TSN 33 is
    // the highest one still held.
    receive_capacity_datagram(&mut a, receive_capacity_ordered(1, GAP_CHUNK))?;
    assert!(!a.is_closed());
    assert_eq!(a.peer_last_tsn, 32);
    assert_eq!(
        receive_capacity_sack(&mut a)?,
        (32, 0, vec![(2, 3)]),
        "data the application already read stays acknowledged"
    );
    Ok(())
}

#[test]
fn test_receive_capacity_stuck_buffer_waits_for_the_next_tsn() -> Result<()> {
    let mut a = receive_capacity_gap_association();
    // TSN 1 and 3 are lost. The other messages wait behind TSN 1 and fill
    // the buffer.
    for tsn in (2..=34).filter(|tsn| *tsn != 3) {
        receive_capacity_datagram(&mut a, receive_capacity_ordered(tsn, GAP_CHUNK))?;
    }
    assert_eq!(a.get_my_receiver_window_credit(), 0);

    // TSN 3 is not the next TSN, so nothing is given up for it. The
    // association stays open, because TSN 1 can still make room.
    a.ack_state = AckState::Idle;
    receive_capacity_datagram(&mut a, receive_capacity_ordered(3, GAP_CHUNK))?;
    assert!(!a.is_closed());
    assert_eq!(a.ack_state, AckState::Immediate);
    assert_eq!(
        receive_capacity_sack(&mut a)?,
        (0, 0, vec![(2, 2), (4, 34)])
    );

    // TSN 1 is the next TSN. TSN 34 is given up for it.
    receive_capacity_datagram(&mut a, receive_capacity_ordered(1, GAP_CHUNK))?;
    assert_eq!(receive_capacity_sack(&mut a)?, (2, 0, vec![(2, 31)]));

    // Two messages can be read now, so TSN 3 waits for a read like any other
    // chunk at a full buffer.
    receive_capacity_datagram(&mut a, receive_capacity_ordered(3, GAP_CHUNK))?;
    assert!(!a.is_closed());
    assert_eq!(a.peer_last_tsn, 2);
    assert!(a.stream(1)?.read()?.is_some());
    receive_capacity_datagram(&mut a, receive_capacity_ordered(3, GAP_CHUNK))?;
    assert_eq!(a.peer_last_tsn, 33);
    assert_eq!(receive_capacity_bytes_held(&a), GAP_WINDOW as usize);
    Ok(())
}

#[test]
fn test_receive_capacity_next_tsn_evicts_at_the_chunk_cap() -> Result<()> {
    let mut a = create_association(TransportConfig::default());
    a.set_state(AssociationState::Established);
    a.peer_last_tsn = 0;
    let fragment = |tsn: u32, first: bool, last: bool| ChunkPayloadData {
        stream_identifier: 1000,
        user_data: Bytes::from_static(b"x"),
        ..receive_capacity_fragment(tsn, first, last)
    };

    // TSN 1 and 2 start a message, and TSN 3, its last fragment, is lost.
    a.handle_data(&fragment(1, true, false))?;
    a.handle_data(&fragment(2, false, false))?;
    // One-byte chunks that start messages which never complete, spread over
    // streams, up to the chunk cap.
    let cap = MAX_RECEIVE_CHUNKS as u32;
    for tsn in 4..=cap + 1 {
        a.handle_data(&ChunkPayloadData {
            tsn,
            stream_identifier: (tsn % 256) as u16,
            beginning_fragment: true,
            user_data: Bytes::from_static(b"x"),
            ..Default::default()
        })?;
    }
    let held = chunks_in_reassembly_queues;
    assert_eq!(held(&a), MAX_RECEIVE_CHUNKS);
    assert_eq!(a.get_my_receiver_window_credit(), 0);
    assert_eq!(a.peer_last_tsn, 2);

    // TSN 3 arrives. One chunk is given up for it, so the count stays at the
    // cap, and the message it completes can be read.
    receive_capacity_datagram(&mut a, fragment(3, false, true))?;
    assert!(!a.is_closed());
    assert_eq!(a.peer_last_tsn, cap);
    assert_eq!(held(&a), MAX_RECEIVE_CHUNKS);
    assert_eq!(receive_capacity_sack(&mut a)?, (cap, 0, vec![]));
    assert!(a.stream(1000)?.read()?.is_some());
    Ok(())
}

/// The DATA chunks in the reassembly queues of all streams, one by one.
fn chunks_in_reassembly_queues(a: &Association) -> usize {
    let held = |s: &StreamState| {
        let queue = &s.reassembly_queue;
        let sets = queue.ordered.iter().chain(&queue.unordered);
        let sets = sets.chain(&queue.unordered_chunks);
        sets.map(|set| set.chunks.len()).sum::<usize>()
    };
    a.streams.values().map(held).sum()
}

#[test]
fn test_data_channel_stats_acceptance_and_delivery() -> Result<()> {
    let mut a = create_association(TransportConfig::default());
    a.set_state(AssociationState::Established);
    let ppi = PayloadProtocolIdentifier::Binary;
    let mut stream = a.create_stream(12, false, ppi).unwrap();
    let initial = stream.stats()?;
    assert_eq!(initial.messages_sent, 0);
    assert_eq!(initial, stream.stats()?);
    stream.write(b"abc")?;
    stream.write_chunk(&Bytes::from_static(b"xy"))?;
    stream.write_sctp(&Bytes::from_static(b"z"), ppi)?;
    stream.write_with_ppi("é".as_bytes(), PayloadProtocolIdentifier::String)?;
    stream.write_with_ppi(&[0], PayloadProtocolIdentifier::BinaryEmpty)?;
    stream.write_with_ppi(&[0], PayloadProtocolIdentifier::StringEmpty)?;
    stream.write_with_ppi(b"control", PayloadProtocolIdentifier::Dcep)?;
    stream.write_with_ppi(b"unknown", PayloadProtocolIdentifier::Unknown)?;
    stream.write(b"")?;
    let mut buffers = [
        Bytes::new(),
        Bytes::from_static(b"first"),
        Bytes::from_static(b"second"),
    ];
    assert_eq!(stream.write_chunks(&mut buffers)?, 5);
    assert_eq!(buffers[2], b"second"[..]);
    let stats = stream.stats()?;
    assert_eq!((stats.messages_sent, stats.bytes_sent), (7, 13));
    assert!(stream.write(&vec![0; 1_000_000]).is_err());
    assert_eq!(stats, stream.stats()?);

    // Fragmentation, reordering and duplicates are accounted only at handoff.
    let data = Bytes::from(vec![42; 3000]);
    stream.write_sctp(&data, ppi)?;
    let before_read = stream.stats()?;
    let receiver = a.streams.get_mut(&12).unwrap();
    let mut fragments = vec![];
    for (i, part) in data.chunks(1000).enumerate() {
        fragments.push(ChunkPayloadData {
            tsn: i as u32 + 1,
            stream_identifier: 12,
            stream_sequence_number: 0,
            beginning_fragment: i == 0,
            ending_fragment: i == 2,
            payload_type: ppi,
            user_data: Bytes::copy_from_slice(part),
            ..Default::default()
        });
    }
    receiver.handle_data(&fragments[2])?;
    receiver.handle_data(&fragments[0])?;
    receiver.handle_data(&fragments[0])?;
    assert!(a.stream(12).unwrap().read()?.is_none());
    a.streams.get_mut(&12).unwrap().handle_data(&fragments[1])?;
    let mut stream = a.stream(12).unwrap();
    let mut message = stream.read()?.unwrap();
    assert_eq!(message.next(1).unwrap().bytes.len(), 1);
    let mut output = vec![0; 3000];
    message.clone().read(&mut output)?;
    message.read(&mut output)?;
    assert!(stream.read()?.is_none());
    let stats = stream.stats()?;
    assert_eq!((stats.messages_received, stats.bytes_received), (1, 3000));
    assert_eq!(stats.messages_sent, before_read.messages_sent);
    stream.finish()?;
    assert!(stream.write(b"rejected").is_err());
    assert_eq!(stats, stream.stats()?);
    Ok(())
}

#[test]
fn test_data_channel_stats_retirement_reuse_and_loss() -> Result<()> {
    let mut a = create_association(TransportConfig::default());
    a.set_state(AssociationState::Established);
    let initial = a
        .create_stream(4, false, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .stats()?;
    a.streams
        .get_mut(&4)
        .unwrap()
        .handle_data(&ChunkPayloadData {
            tsn: 1,
            stream_identifier: 4,
            beginning_fragment: true,
            ending_fragment: true,
            payload_type: PayloadProtocolIdentifier::StringEmpty,
            user_data: Bytes::from_static(&[0]),
            ..Default::default()
        })?;
    a.retire_stream(4, 1);
    assert!(a.stream(4).unwrap().read()?.is_some());
    let mut finals = vec![];
    while let Some(event) = a.poll() {
        if let Event::DataChannelStatsFinal(stats) = event {
            finals.push(stats);
        }
    }
    assert_eq!(finals.len(), 1);
    assert_eq!(finals[0].generation, initial.generation);
    assert_eq!(
        (finals[0].messages_received, finals[0].bytes_received),
        (1, 0)
    );
    let fresh = a
        .create_stream(4, false, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .stats()?;
    assert_ne!(fresh.generation, initial.generation);
    assert_eq!(fresh.messages_received, 0);
    a.close()?;
    a.close()?;
    while let Some(event) = a.poll() {
        if let Event::DataChannelStatsFinal(stats) = event {
            finals.push(stats);
        }
    }
    assert_eq!(finals.len(), 2);
    assert_eq!(finals[1], fresh);
    Ok(())
}

#[test]
fn test_data_channel_stats_receive_projection_and_isolation() -> Result<()> {
    let mut a = create_association(TransportConfig::default());
    a.set_state(AssociationState::Established);
    a.create_stream(1, false, PayloadProtocolIdentifier::Binary)
        .unwrap();
    let untouched = a
        .create_stream(2, false, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .stats()?;
    let mut other = create_association(TransportConfig::default());
    let separate = other
        .create_stream(1, false, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .stats()?;
    let payloads = [
        (PayloadProtocolIdentifier::Binary, &b"abc"[..]),
        (PayloadProtocolIdentifier::String, "é".as_bytes()),
        (PayloadProtocolIdentifier::StringEmpty, &b"\0"[..]),
        (PayloadProtocolIdentifier::BinaryEmpty, &b"\0"[..]),
        (PayloadProtocolIdentifier::Dcep, &b"control"[..]),
        (PayloadProtocolIdentifier::Unknown, &b"unknown"[..]),
    ];
    for (i, (ppi, data)) in payloads.into_iter().enumerate() {
        a.streams
            .get_mut(&1)
            .unwrap()
            .handle_data(&ChunkPayloadData {
                tsn: i as u32 + 1,
                stream_sequence_number: i as u16,
                stream_identifier: 1,
                beginning_fragment: true,
                ending_fragment: true,
                payload_type: ppi,
                user_data: Bytes::copy_from_slice(data),
                ..Default::default()
            })?;
        a.stream(1)?.read()?.unwrap();
    }
    let stats = a.stream(1)?.stats()?;
    assert_eq!((stats.messages_received, stats.bytes_received), (4, 5));
    assert_eq!(a.stream(2)?.stats()?, untouched);
    assert_eq!(other.stream(1)?.stats()?, separate);
    // A closed receive half rejects reads without changing cumulative totals.
    a.stream(1)?.stop()?;
    assert!(a.stream(1)?.read().is_err());
    assert_eq!(a.stream(1)?.stats()?, stats);
    Ok(())
}

#[test]
fn test_data_channel_stats_failed_queue_and_abandoned_receive() -> Result<()> {
    let mut a = create_association(TransportConfig::default());
    let before = a
        .create_stream(1, false, PayloadProtocolIdentifier::Binary)
        .unwrap()
        .stats()?;
    // Queueing rejects a write before the association is established.
    assert!(a.stream(1)?.write(b"not accepted").is_err());
    assert_eq!(a.stream(1)?.stats()?, before);
    a.set_state(AssociationState::Established);
    a.streams
        .get_mut(&1)
        .unwrap()
        .handle_data(&ChunkPayloadData {
            tsn: 1,
            stream_identifier: 1,
            beginning_fragment: true,
            ending_fragment: false,
            payload_type: PayloadProtocolIdentifier::Binary,
            user_data: Bytes::from_static(b"incomplete"),
            ..Default::default()
        })?;
    assert!(a.stream(1)?.read()?.is_none());
    a.streams
        .get_mut(&1)
        .unwrap()
        .reassembly_queue
        .forward_tsn_for_ordered(0);
    assert!(a.stream(1)?.read()?.is_none());
    assert_eq!(a.stream(1)?.stats()?, before);
    a.next_stream_generation = u64::MAX;
    assert!(
        a.create_stream(2, false, PayloadProtocolIdentifier::Binary)
            .is_none()
    );
    assert_eq!(a.stream(1)?.stats()?, before);
    Ok(())
}

fn queue_pending(a: &mut Association, chunk: ChunkPayloadData) {
    a.outbound_queue.push(vec![chunk]);
}

fn queue_inflight(a: &mut Association, mut chunk: ChunkPayloadData) {
    // These fixtures insert one complete message through the real scheduler.
    chunk.beginning_fragment = true;
    chunk.ending_fragment = true;
    let tsn = chunk.tsn;
    queue_pending(a, chunk);
    a.outbound_queue
        .send_next(&mut { tsn }, Instant::now())
        .unwrap();
}

fn fragmented_retransmission_fixture(limit: u32) -> Association {
    let mut a = Association {
        state: AssociationState::Established,
        use_forward_tsn: true,
        my_next_tsn: 1,
        max_send_message_size: 100,
        max_receive_message_size: 100,
        max_payload_size: 4,
        cwnd: 100,
        rwnd: 100,
        mtu: 1400,
        ..Default::default()
    };
    a.create_stream(1, false, PayloadProtocolIdentifier::Binary)
        .unwrap();
    let mut stream = a.stream(1).unwrap();
    stream
        .set_reliability_params(false, ReliabilityType::Rexmit, limit)
        .unwrap();
    stream.write(b"abcdefghij").unwrap();
    a
}

#[test]
fn test_fast_retransmission_abandons_message_and_pending_tail() {
    let now = Instant::now();
    let mut a = fragmented_retransmission_fixture(0);
    a.send_next_data_chunk(now).unwrap();
    a.send_next_data_chunk(now).unwrap();
    for tsn in 1..=2 {
        a.outbound_queue.get_mut(tsn).unwrap().miss_indicator = 3;
    }
    a.will_retransmit_fast = true;
    assert!(
        a.gather_outbound_fast_retransmission_packets(vec![], now)
            .is_empty()
    );
    assert!(a.outbound_queue.is_abandoned(1));
    assert!(a.outbound_queue.is_abandoned(2));
    assert_eq!(a.outbound_queue.pending_len(), 0);
    assert_eq!(a.stream(1).unwrap().buffered_amount().unwrap(), 0);
    assert_eq!(a.my_next_tsn, 4);
    let packets = a.gather_outbound_forward_tsn_packets(vec![]);
    assert_eq!(packets.len(), 1);
    let packet = Packet::unmarshal(&packets[0]).unwrap();
    let forward = packet.chunks[0]
        .as_any()
        .downcast_ref::<ChunkForwardTsn>()
        .unwrap();
    assert_eq!(forward.new_cumulative_tsn, 3);
    assert_eq!(forward.streams[0].identifier, 1);
    assert_eq!(forward.streams[0].sequence, 0);
}

#[test]
fn test_later_fragment_exhaustion_cancels_earlier_scheduled_retry() {
    let now = Instant::now();
    let mut a = fragmented_retransmission_fixture(1);
    a.send_next_data_chunk(now).unwrap();
    a.send_next_data_chunk(now).unwrap();
    // Chunks keep independent retry counts. Once one exhausts its allowance,
    // even siblings already selected in this batch must be abandoned.
    a.outbound_queue.get_mut(2).unwrap().nsent = 2;
    a.outbound_queue.mark_all_to_retransmit();
    assert!(a.get_data_packets_to_retransmit(now).is_empty());
    assert!(a.outbound_queue.is_abandoned(1));
    assert!(a.outbound_queue.is_abandoned(2));
    assert_eq!(a.outbound_queue.pending_len(), 0);
    assert_eq!(a.stream(1).unwrap().buffered_amount().unwrap(), 0);
}

#[test]
fn test_fast_retry_counts_toward_timer_retransmission_limit() {
    for limit in [1, 2] {
        let now = Instant::now();
        let mut a = fragmented_retransmission_fixture(limit);
        for _ in 0..3 {
            a.send_next_data_chunk(now).unwrap();
        }
        for tsn in 1..=3 {
            a.outbound_queue.get_mut(tsn).unwrap().miss_indicator = 3;
        }
        a.will_retransmit_fast = true;
        assert_eq!(
            a.gather_outbound_fast_retransmission_packets(vec![], now)
                .len(),
            1
        );
        for tsn in 1..=3 {
            assert_eq!(a.outbound_queue.get(tsn).unwrap().nsent, 2);
            assert!(!a.outbound_queue.is_abandoned(tsn));
        }
        a.outbound_queue.mark_all_to_retransmit();
        let packets = a.get_data_packets_to_retransmit(now);
        assert_eq!(packets.len(), (limit - 1) as usize);
        if limit == 2 {
            a.outbound_queue.mark_all_to_retransmit();
            assert!(a.get_data_packets_to_retransmit(now).is_empty());
        }
        for tsn in 1..=3 {
            assert_eq!(a.outbound_queue.get(tsn).unwrap().nsent, limit + 1);
            assert!(a.outbound_queue.is_abandoned(tsn));
        }
    }
}

#[test]
fn test_timer_retransmission_cut_short_by_window_resumes_on_next_pass() {
    let now = Instant::now();
    let mut a = fragmented_retransmission_fixture(10);
    for _ in 0..3 {
        a.send_next_data_chunk(now).unwrap();
    }
    let sent = |a: &Association| [1, 2, 3].map(|tsn| a.outbound_queue.get(tsn).unwrap().nsent);
    // Before any T3-rtx timeout no chunk is marked: a pass selects nothing.
    assert!(a.get_data_packets_to_retransmit(now).is_empty());

    a.outbound_queue.mark_all_to_retransmit();
    // The window takes the first chunk alone: the two others stay marked.
    a.cwnd = 4;
    assert_eq!(a.get_data_packets_to_retransmit(now).len(), 1);
    assert_eq!(sent(&a), [2, 1, 1]);
    a.cwnd = 100;
    assert_eq!(a.get_data_packets_to_retransmit(now).len(), 1);
    assert_eq!(sent(&a), [2, 2, 2]);
    // Every marked chunk went out: a further pass has nothing left...
    assert!(a.get_data_packets_to_retransmit(now).is_empty());
    assert_eq!(sent(&a), [2, 2, 2]);
    // ...until the next timeout marks them again.
    a.outbound_queue.mark_all_to_retransmit();
    assert_eq!(a.get_data_packets_to_retransmit(now).len(), 1);
    assert_eq!(sent(&a), [3, 3, 3]);
}

#[test]
fn abandoned_retry_message_releases_credit_without_ack_credit() {
    let now = Instant::now();
    let mut a = fragmented_retransmission_fixture(0);
    a.send_next_data_chunk(now).unwrap();
    a.send_next_data_chunk(now).unwrap();
    assert_eq!(a.stream(1).unwrap().buffered_amount().unwrap(), 10);
    a.outbound_queue.mark_all_to_retransmit();
    assert!(a.get_data_packets_to_retransmit(now).is_empty());
    assert_eq!(a.outbound_queue.inflight_bytes(), 0);
    assert_eq!(a.stream(1).unwrap().buffered_amount().unwrap(), 0);
    assert_eq!(
        a.events
            .iter()
            .filter(|event| matches!(
                event,
                Event::Stream(StreamEvent::BufferedAmountLow { id: 1 })
            ))
            .count(),
        1
    );
    let rto = a.rto_mgr.get_rto();
    let (credit, _) = a
        .process_selective_ack(
            &ChunkSelectiveAck {
                cumulative_tsn_ack: 3,
                ..Default::default()
            },
            now + Duration::from_millis(200),
        )
        .unwrap();
    assert!(credit.is_empty());
    assert_eq!(a.rto_mgr.get_rto(), rto);
    assert_eq!(a.outbound_queue.inflight_len(), 0);
}

#[test]
fn retry_abandonment_does_not_credit_reused_stream() {
    let now = Instant::now();
    let mut a = fragmented_retransmission_fixture(0);
    a.send_next_data_chunk(now).unwrap();
    // Model the old stream's removal while its retransmission metadata remains.
    a.streams.remove(&1);
    a.create_stream(1, false, PayloadProtocolIdentifier::Binary)
        .unwrap();
    a.stream(1).unwrap().write(b"new").unwrap();
    a.outbound_queue.mark_all_to_retransmit();
    assert!(a.get_data_packets_to_retransmit(now).is_empty());
    assert_eq!(a.stream(1).unwrap().buffered_amount().unwrap(), 3);
    assert_eq!(a.outbound_queue.pending_bytes(), 3);
    assert!(a.events.iter().all(|event| !matches!(
        event,
        Event::Stream(StreamEvent::BufferedAmountLow { id: 1 })
    )));
}

#[test]
fn review_fast_abandonment_cancels_pending_fragments_in_same_poll() {
    let now = Instant::now();
    let mut a = fragmented_retransmission_fixture(0);
    a.send_next_data_chunk(now).unwrap();
    // Three missing reports make the original a fast-recovery candidate.
    // The congestion window also permits the pending tail in this poll.
    a.outbound_queue.get_mut(1).unwrap().miss_indicator = 3;
    a.will_retransmit_fast = true;
    let (packets, _) = a.gather_outbound(now);
    assert!(a.outbound_queue.is_abandoned(1));
    for raw in packets {
        let packet = Packet::unmarshal(&raw).unwrap();
        for chunk in packet.chunks {
            if let Some(data) = chunk.as_any().downcast_ref::<ChunkPayloadData>() {
                assert!(
                    !a.outbound_queue.is_abandoned(data.tsn),
                    "poll emitted TSN {} after abandoning its whole message",
                    data.tsn
                );
            }
        }
    }
}

fn check_old_generation_ack_credit(gap_ack: bool) {
    use crate::chunk::chunk_selective_ack::GapAckBlock;
    let now = Instant::now();
    let mut a = fragmented_retransmission_fixture(0);
    a.send_next_data_chunk(now).unwrap();
    // Same generation transition as retry_abandonment_does_not_credit_reused_stream.
    a.streams.remove(&1);
    a.create_stream(1, false, PayloadProtocolIdentifier::Binary)
        .unwrap();
    a.stream(1).unwrap().write(b"new").unwrap();
    let sack = ChunkSelectiveAck {
        cumulative_tsn_ack: if gap_ack { 0 } else { 1 },
        gap_ack_blocks: if gap_ack {
            vec![GapAckBlock { start: 1, end: 1 }]
        } else {
            vec![]
        },
        advertised_receiver_window_credit: 100,
        ..Default::default()
    };
    a.handle_sack(&sack, now + Duration::from_millis(20))
        .unwrap();
    assert_eq!(
        a.stream(1).unwrap().buffered_amount().unwrap(),
        3,
        "old generation ACK must not release new stream credit (gap={gap_ack})"
    );
    assert!(a.events.iter().all(|event| !matches!(
        event,
        Event::Stream(StreamEvent::BufferedAmountLow { id: 1 })
    )));
}

#[test]
fn review_old_generation_cumulative_ack_preserves_new_stream_credit() {
    check_old_generation_ack_credit(false);
}

#[test]
fn review_old_generation_gap_ack_preserves_new_stream_credit() {
    check_old_generation_ack_credit(true);
}

#[test]
fn cancelled_retry_batch_reuses_window_for_unrelated_message() {
    let now = Instant::now();
    let mut a = fragmented_retransmission_fixture(1);
    for _ in 0..3 {
        a.send_next_data_chunk(now).unwrap();
    }
    a.stream(1).unwrap().write(b"live").unwrap();
    a.send_next_data_chunk(now).unwrap();
    a.outbound_queue.get_mut(2).unwrap().nsent = 2;
    a.outbound_queue.mark_all_to_retransmit();
    a.cwnd = 4;
    let packets = a.get_data_packets_to_retransmit(now);
    assert_eq!(
        packets.len(),
        1,
        "cancelled siblings must release this batch's window"
    );
    assert_eq!(packets[0].chunks.len(), 1);
    let data = packets[0].chunks[0]
        .as_any()
        .downcast_ref::<ChunkPayloadData>()
        .unwrap();
    assert_eq!(data.tsn, 4);
    assert_eq!(&data.user_data[..], b"live");
    assert_eq!(
        a.outbound_queue.get(1).unwrap().nsent,
        1,
        "cancelled selection was never sent"
    );
}

#[test]
fn gap_ack_after_abandoned_prefix_restarts_outstanding_timer() {
    let now = Instant::now();
    let mut a = fragmented_retransmission_fixture(0);
    for _ in 0..3 {
        a.send_next_data_chunk(now).unwrap();
    }
    assert!(a.abandon_if_needed(1, now));
    a.stream(1).unwrap().write(b"live").unwrap();
    a.send_next_data_chunk(now).unwrap();
    a.timers.start(Timer::T3RTX, now, 1000);
    let ack_time = now + Duration::from_millis(100);
    a.handle_sack(
        &ChunkSelectiveAck {
            cumulative_tsn_ack: 0,
            gap_ack_blocks: vec![crate::chunk::chunk_selective_ack::GapAckBlock {
                start: 4,
                end: 4,
            }],
            advertised_receiver_window_credit: 100,
            ..Default::default()
        },
        ack_time,
    )
    .unwrap();
    assert_eq!(
        a.timers.get(Timer::T3RTX),
        Some(ack_time + Duration::from_millis(a.rto_mgr.get_rto()))
    );
}

#[test]
fn late_ack_of_abandoned_data_resets_errors_but_duplicates_do_not() {
    let now = Instant::now();
    let mut a = fragmented_retransmission_fixture(0);
    a.send_next_data_chunk(now).unwrap();
    assert!(a.abandon_if_needed(1, now));
    a.timers = TimerTable::new(None, Some(1), 60000);
    a.timers.start(Timer::T3RTX, now, 1);
    assert_eq!(
        a.timers
            .is_expired(Timer::T3RTX, now + Duration::from_millis(1)),
        (true, false, 1)
    );
    let sack = ChunkSelectiveAck {
        cumulative_tsn_ack: 0,
        gap_ack_blocks: vec![crate::chunk::chunk_selective_ack::GapAckBlock { start: 1, end: 1 }],
        advertised_receiver_window_credit: 100,
        ..Default::default()
    };
    a.handle_sack(&sack, now + Duration::from_millis(2))
        .unwrap();
    a.timers.start(Timer::T3RTX, now, 1);
    assert_eq!(
        a.timers
            .is_expired(Timer::T3RTX, now + Duration::from_millis(2)),
        (true, false, 1)
    );
    a.handle_sack(&sack, now + Duration::from_millis(3))
        .unwrap();
    a.timers.start(Timer::T3RTX, now, 1);
    assert_eq!(
        a.timers
            .is_expired(Timer::T3RTX, now + Duration::from_millis(4)),
        (true, true, 2)
    );
}

#[test]
fn forward_only_marker_ack_does_not_reset_peer_errors() {
    let now = Instant::now();
    let mut a = fragmented_retransmission_fixture(0);
    a.send_next_data_chunk(now).unwrap();
    assert!(a.abandon_if_needed(1, now));
    assert_eq!(a.outbound_queue.get(2).unwrap().nsent, 0);
    a.timers = TimerTable::new(None, Some(1), 60000);
    a.timers.start(Timer::T3RTX, now, 1);
    assert_eq!(
        a.timers
            .is_expired(Timer::T3RTX, now + Duration::from_millis(1)),
        (true, false, 1)
    );
    a.handle_sack(
        &ChunkSelectiveAck {
            cumulative_tsn_ack: 0,
            gap_ack_blocks: vec![crate::chunk::chunk_selective_ack::GapAckBlock {
                start: 2,
                end: 2,
            }],
            advertised_receiver_window_credit: 100,
            ..Default::default()
        },
        now + Duration::from_millis(2),
    )
    .unwrap();
    a.timers.start(Timer::T3RTX, now, 1);
    assert_eq!(
        a.timers
            .is_expired(Timer::T3RTX, now + Duration::from_millis(4)),
        (true, true, 2)
    );
}

// DATA chunks without user data, RFC 9260 sections 3.3.1, 6.2 and 3.3.10.9.

const NO_USER_DATA_PEER_TAG: u32 = 0x0bad_c0de;
const NO_USER_DATA_CUMULATIVE_TSN: u32 = 99;

#[test]
fn test_data_without_user_data_is_answered_with_abort_no_user_data() -> Result<()> {
    let cumulative = NO_USER_DATA_CUMULATIVE_TSN;
    // The states that receive DATA, RFC 9260 section 6.
    for state in [
        AssociationState::Established,
        AssociationState::ShutdownPending,
        AssociationState::ShutdownSent,
    ] {
        // The next expected TSN, one behind a gap, a duplicate of the
        // cumulative TSN, and one on the far side of the TSN wrap.
        for tsn in [cumulative + 1, cumulative + 2, cumulative, u32::MAX] {
            let chunk = no_user_data_chunk(tsn);
            assert_eq!(
                chunk.marshal()?[2..4],
                [0, 16],
                "the Length field of a DATA chunk with no user data is 16"
            );

            let mut a = no_user_data_association(state);
            no_user_data_datagram(&mut a, vec![chunk])?;

            assert_eq!(
                stored_data_chunks(&a),
                0,
                "RFC 9260 section 3.3.1: L MUST be greater than 0, \
                 so a DATA chunk with no user data is never stored ({state}, tsn={tsn})"
            );
            assert_eq!(
                a.peer_last_tsn, cumulative,
                "a DATA chunk with no user data must not move the cumulative TSN ({state})"
            );

            let packets = a.gather_outbound(Instant::now()).0;
            assert_eq!(
                packets.len(),
                1,
                "RFC 9260 section 6.2: one ABORT answers a DATA chunk with \
                 no user data ({state}, tsn={tsn})"
            );
            assert_eq!(
                outbound_chunk_bytes(&packets[0])?,
                abort_no_user_data_bytes(tsn),
                "RFC 9260 sections 6.2 and 3.3.10.9: ABORT with one \"No User Data\" \
                 cause carrying the TSN of the offending chunk ({state}, tsn={tsn})"
            );

            assert!(
                a.is_closed(),
                "RFC 9260 section 3.3.7: sending ABORT closes the association ({state})"
            );
            assert!(
                core::iter::from_fn(|| a.poll()).any(|event| matches!(
                    event,
                    Event::AssociationLost {
                        reason: AssociationError::TransportError
                    }
                )),
                "the embedder learns that the peer violated the protocol ({state})"
            );
        }
    }
    Ok(())
}

/// An unordered middle fragment with no user data. With neither the B nor the
/// E bit it never completes a message, so a receiver that accepts it keeps it.
fn no_user_data_chunk(tsn: u32) -> ChunkPayloadData {
    ChunkPayloadData {
        tsn,
        stream_identifier: 1,
        unordered: true,
        ..Default::default()
    }
}

fn no_user_data_association(state: AssociationState) -> Association {
    let mut a = create_association(TransportConfig::default());
    // Skip the handshake: drop the INIT a new client queues and install what
    // the handshake would have negotiated.
    a.control_queue.clear();
    a.peer_verification_tag = NO_USER_DATA_PEER_TAG;
    a.peer_last_tsn = NO_USER_DATA_CUMULATIVE_TSN;
    a.set_state(state);
    a
}

/// Feeds the chunks to the association as one datagram from the peer, through
/// the parser, the way `Endpoint::handle` hands it over.
fn no_user_data_datagram(a: &mut Association, chunks: Vec<ChunkPayloadData>) -> Result<()> {
    let packet = Packet {
        common_header: CommonHeader {
            source_port: a.destination_port,
            destination_port: a.source_port,
            verification_tag: a.my_verification_tag,
        },
        chunks: chunks
            .into_iter()
            .map(|chunk| Box::new(chunk) as Box<dyn Chunk + Send + Sync>)
            .collect(),
    }
    .marshal()?;
    a.handle_event(AssociationEvent(AssociationEventInner::Datagram(
        Transmit {
            now: Instant::now(),
            remote: a.remote_addr(),
            ecn: None,
            local_ip: None,
            payload: Payload::PartialDecode(crate::packet::PartialDecode::unmarshal(&packet)?),
        },
    )));
    Ok(())
}

/// DATA chunks the association holds on to, in any of its receive queues.
fn stored_data_chunks(a: &Association) -> usize {
    a.payload_queue.len()
        + a.deferred_reset_data.len()
        + a.streams
            .values()
            .map(|s| {
                let q = &s.reassembly_queue;
                q.unordered_chunks.len()
                    + q.ordered.iter().map(|c| c.chunks.len()).sum::<usize>()
                    + q.unordered.iter().map(|c| c.chunks.len()).sum::<usize>()
            })
            .sum::<usize>()
}

/// The chunks of a packet the association wants to send, as raw bytes after
/// the 12-byte common header, once its verification tag has been checked.
fn outbound_chunk_bytes(raw: &Bytes) -> Result<Bytes> {
    let packet = crate::packet::PartialDecode::unmarshal(raw)?.finish()?;
    assert_eq!(
        packet.common_header.verification_tag, NO_USER_DATA_PEER_TAG,
        "RFC 9260 sections 8.5 and 8.5.1 B: outbound packets carry the peer's verification tag"
    );
    Ok(raw.slice(COMMON_HEADER_SIZE as usize..))
}

/// The ABORT of RFC 9260 section 6.2 exactly as it goes on the wire.
fn abort_no_user_data_bytes(tsn: u32) -> Vec<u8> {
    let mut expected = vec![
        6, // RFC 9260 section 3.3.7: chunk type ABORT
        0, // T bit clear: the packet carries the peer's own verification tag
        0, 12, // chunk length: 4-byte chunk header + one 8-byte error cause
        0, 9, // RFC 9260 section 3.3.10.9: Cause Code = 9, "No User Data"
        0, 8, // RFC 9260 section 3.3.10.9: Cause Length = 8
    ];
    expected.extend_from_slice(&tsn.to_be_bytes());
    expected
}

/// A flood of DATA chunks with no user data. The TSNs skip every other value
/// so that none of them becomes cumulative.
#[test]
fn test_data_without_user_data_is_never_stored() -> Result<()> {
    const PACKETS: u32 = 50;
    // 12-byte common header + 74 chunks of 16 bytes = 1196 bytes per datagram.
    const CHUNKS_PER_PACKET: u32 = 74;

    let mut a = no_user_data_association(AssociationState::Established);
    let window = a.get_my_receiver_window_credit();
    let mut sent = vec![];
    let mut tsn = NO_USER_DATA_CUMULATIVE_TSN;
    for _ in 0..PACKETS {
        let chunks = (0..CHUNKS_PER_PACKET)
            .map(|_| {
                tsn += 2;
                no_user_data_chunk(tsn)
            })
            .collect();
        no_user_data_datagram(&mut a, chunks)?;
        sent.extend(a.gather_outbound(Instant::now()).0);
    }

    assert_eq!(
        stored_data_chunks(&a),
        0,
        "RFC 9260 section 3.3.1: L MUST be greater than 0. The peer sent {} DATA chunks \
         with no user data and the receive window still reads {} of {} bytes",
        PACKETS * CHUNKS_PER_PACKET,
        a.get_my_receiver_window_credit(),
        window
    );
    assert_eq!(
        sent.len(),
        1,
        "RFC 9260 section 6.2: the first DATA chunk with no user data is answered \
         with one ABORT and nothing follows it"
    );
    assert_eq!(
        outbound_chunk_bytes(&sent[0])?,
        abort_no_user_data_bytes(NO_USER_DATA_CUMULATIVE_TSN + 2),
        "RFC 9260 section 3.3.10.9: the cause carries the TSN of the first offending chunk"
    );
    assert!(
        a.is_closed(),
        "RFC 9260 section 3.3.7: sending ABORT closes the association"
    );
    Ok(())
}

#[test]
fn test_data_without_user_data_stops_processing_the_packet() -> Result<()> {
    let cumulative = NO_USER_DATA_CUMULATIVE_TSN;
    let mut a = no_user_data_association(AssociationState::Established);
    no_user_data_datagram(
        &mut a,
        vec![
            one_byte_message(cumulative + 1),
            no_user_data_chunk(cumulative + 2),
            one_byte_message(cumulative + 3),
        ],
    )?;

    let packets = a.gather_outbound(Instant::now()).0;
    assert_eq!(
        packets.len(),
        1,
        "RFC 9260 section 6.2: one ABORT, and no SACK for a closed association"
    );
    assert_eq!(
        outbound_chunk_bytes(&packets[0])?,
        abort_no_user_data_bytes(cumulative + 2),
        "RFC 9260 section 3.3.10.9: the cause names the chunk with no user data, \
         not its neighbours"
    );
    assert_eq!(
        a.stats.get_num_datas(),
        2,
        "chunks bundled behind the offending one are not processed once the \
         association is aborted"
    );
    assert!(a.is_closed());
    Ok(())
}

fn one_byte_message(tsn: u32) -> ChunkPayloadData {
    ChunkPayloadData {
        tsn,
        stream_identifier: 1,
        beginning_fragment: true,
        ending_fragment: true,
        // RFC 8831 section 6.6 sends an empty WebRTC message as one zero byte.
        payload_type: PayloadProtocolIdentifier::BinaryEmpty,
        user_data: Bytes::from_static(&[0]),
        ..Default::default()
    }
}

/// Outside the states that receive DATA, a chunk with no user data is
/// discarded without an ABORT, RFC 9260 section 6.
#[test]
fn test_data_without_user_data_is_discarded_outside_data_transfer_states() -> Result<()> {
    for state in [
        AssociationState::Closed,
        AssociationState::CookieWait,
        AssociationState::CookieEchoed,
        AssociationState::ShutdownReceived,
        AssociationState::ShutdownAckSent,
    ] {
        let mut a = no_user_data_association(state);
        for tsn in 1..=8 {
            no_user_data_datagram(
                &mut a,
                vec![no_user_data_chunk(NO_USER_DATA_CUMULATIVE_TSN + 2 * tsn)],
            )?;
        }

        assert_eq!(
            stored_data_chunks(&a),
            0,
            "RFC 9260 section 3.3.1: L MUST be greater than 0, \
             so a DATA chunk with no user data is never stored ({state})"
        );
        assert!(
            a.streams.is_empty(),
            "a discarded DATA chunk must not open its stream ({state})"
        );
        assert_eq!(
            a.peer_last_tsn, NO_USER_DATA_CUMULATIVE_TSN,
            "a discarded DATA chunk must not move the cumulative TSN ({state})"
        );
        assert!(
            a.gather_outbound(Instant::now()).0.is_empty(),
            "RFC 9260 section 6: outside ESTABLISHED, SHUTDOWN-PENDING and SHUTDOWN-SENT \
             the chunk is discarded without a reply ({state})"
        );
        assert_eq!(a.state(), state, "discarding leaves the state alone");
        assert!(
            a.poll().is_none(),
            "discarding raises no event for the embedder ({state})"
        );
    }
    Ok(())
}

/// One byte of user data is legal. WebRTC sends an empty message that way,
/// RFC 8831 section 6.6.
#[test]
fn test_data_with_one_byte_of_user_data_is_accepted() -> Result<()> {
    let cumulative = NO_USER_DATA_CUMULATIVE_TSN;
    let mut chunk = one_byte_message(cumulative + 1);
    chunk.immediate_sack = true;
    assert_eq!(
        chunk.marshal()?[2..4],
        [0, 17],
        "RFC 9260 section 3.3.1: one byte of user data gives Length = 17"
    );

    let mut a = no_user_data_association(AssociationState::Established);
    no_user_data_datagram(&mut a, vec![chunk])?;

    assert!(
        !a.is_closed(),
        "a one-byte DATA chunk is legal and must not abort the association"
    );
    assert_eq!(a.peer_last_tsn, cumulative + 1);

    let packets = a.gather_outbound(Instant::now()).0;
    assert_eq!(packets.len(), 1, "the chunk is acknowledged");
    let packet = crate::packet::PartialDecode::unmarshal(&packets[0])?.finish()?;
    assert_eq!(packet.chunks.len(), 1);
    let sack = packet.chunks[0]
        .as_any()
        .downcast_ref::<ChunkSelectiveAck>()
        .expect("a SACK, not an ABORT");
    assert_eq!(sack.cumulative_tsn_ack, cumulative + 1);

    let message = a.stream(1)?.read_sctp()?.expect("the message is readable");
    assert_eq!(message.ppi, PayloadProtocolIdentifier::BinaryEmpty);
    assert_eq!(message.len(), 1);
    Ok(())
}

/// An empty write queues no DATA chunk, RFC 9260 section 6.2.
#[test]
fn test_write_never_queues_data_without_user_data() -> Result<()> {
    let mut a = no_user_data_association(AssociationState::Established);
    let mut stream = a
        .create_stream(1, false, PayloadProtocolIdentifier::Binary)
        .unwrap();
    assert_eq!(stream.write(b"")?, 0);
    assert_eq!(stream.write_chunk(&Bytes::new())?, 0);
    assert_eq!(
        stream.write_sctp(&Bytes::new(), PayloadProtocolIdentifier::StringEmpty)?,
        0
    );
    assert_eq!(
        stream.write_with_ppi(&[], PayloadProtocolIdentifier::BinaryEmpty)?,
        0
    );
    assert_eq!(stream.write_chunks(&mut [Bytes::new()])?, 0);
    assert_eq!(
        a.outbound_queue.pending_len(),
        0,
        "RFC 9260 section 6.2: an empty write must not queue a DATA chunk"
    );
    assert!(
        a.gather_outbound(Instant::now()).0.is_empty(),
        "RFC 9260 section 6.2: an endpoint SHOULD NOT send a DATA chunk with no user data"
    );

    a.stream(1)?
        .write_with_ppi(&[0], PayloadProtocolIdentifier::BinaryEmpty)?;
    let packets = a.gather_outbound(Instant::now()).0;
    assert_eq!(packets.len(), 1);
    let chunks = outbound_chunk_bytes(&packets[0])?;
    assert_eq!(
        chunks[..4],
        [0, 3, 0, 17],
        "an empty WebRTC message leaves as one unfragmented DATA chunk with Length = 17"
    );
    Ok(())
}

#[test]
fn test_cyclic_ssns_with_forward_tsn_in_one_packet_do_not_panic() -> Result<()> {
    assert_eq!(
        cyclic_ssn_packet(&Bytes::new())?.marshal()?.len(),
        448,
        "the reported packet: 22 empty DATA chunks and 7 FORWARD-TSN chunks"
    );

    // The report sent the packet before COOKIE-ECHO; the queue is just as
    // reachable on an established association and with DATA that carries bytes.
    for state in [AssociationState::Closed, AssociationState::Established] {
        for user_data in [Bytes::new(), Bytes::from_static(b"x")] {
            let mut a = create_association(TransportConfig::default());
            a.state = state;
            a.use_forward_tsn = true;
            a.peer_last_tsn = 999;

            // Other checks may refuse this packet; it must not panic.
            let handled = a.handle_inbound(cyclic_ssn_packet(&user_data)?, Instant::now());

            if state == AssociationState::Established && !user_data.is_empty() {
                handled?;
                while let Some(chunks) = a.stream(0)?.read()? {
                    assert!(chunks.is_complete());
                }
            }
        }
    }
    Ok(())
}

/// `CYCLIC_SSN_PACKET` as one SCTP packet on stream 0, TSNs from 1000.
fn cyclic_ssn_packet(user_data: &Bytes) -> Result<Packet> {
    use crate::queue::queue_test::{CYCLIC_SSN_PACKET, OrderedOp};

    let chunks = (1000..)
        .zip(CYCLIC_SSN_PACKET)
        .map(|(tsn, op)| -> Box<dyn Chunk + Send + Sync> {
            match op {
                OrderedOp::Data { ssn, complete } => Box::new(ChunkPayloadData {
                    tsn,
                    stream_sequence_number: ssn,
                    beginning_fragment: true,
                    ending_fragment: complete,
                    user_data: user_data.clone(),
                    ..Default::default()
                }),
                OrderedOp::Forward { last_ssn } => Box::new(ChunkForwardTsn {
                    new_cumulative_tsn: tsn,
                    streams: vec![ChunkForwardTsnStream {
                        identifier: 0,
                        sequence: last_ssn,
                    }],
                }),
            }
        })
        .collect();
    let packet = Packet {
        common_header: CommonHeader {
            source_port: 5000,
            destination_port: 5000,
            verification_tag: 7,
        },
        chunks,
    };
    // Through the wire format, as the peer's bytes arrive.
    Packet::unmarshal(&packet.marshal()?)
}

/// A whole one-byte ordered message.
fn one_byte_stream_message(tsn: u32, stream_identifier: StreamId, ssn: u16) -> ChunkPayloadData {
    ChunkPayloadData {
        tsn,
        stream_identifier,
        stream_sequence_number: ssn,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(b"x"),
        ..Default::default()
    }
}

/// What the reassembly queues of all streams hold, counted stream by stream.
fn bytes_in_reassembly_queues(a: &Association) -> usize {
    let held = |s: &StreamState| s.get_num_bytes_in_reassembly_queue();
    a.streams.values().map(held).sum()
}

#[test]
fn test_receive_credit_follows_the_reassembly_queues() {
    for seed in 0..300u64 {
        // xorshift64
        let mut state = (seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut below = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };

        let mut a = Association {
            state: AssociationState::Established,
            max_receive_buffer_size: 256,
            max_receive_message_size: 24,
            max_payload_size: 1200,
            use_forward_tsn: true,
            ..Default::default()
        };
        let mut tsn = 0;

        for step in 0..150 {
            let stream_identifier = below(3) as StreamId;
            let failed = match below(12) {
                0..=6 => {
                    // now and then a TSN is skipped and comes later, or never
                    tsn += 1;
                    let late = below(6) == 0;
                    tsn += u32::from(late);
                    a.handle_data(&ChunkPayloadData {
                        tsn: if below(8) == 0 { tsn - 1 } else { tsn },
                        stream_identifier,
                        stream_sequence_number: below(6) as u16,
                        unordered: below(3) == 0,
                        beginning_fragment: below(2) == 0,
                        ending_fragment: below(2) == 0,
                        user_data: Bytes::from(vec![0; 1 + below(8) as usize]),
                        ..Default::default()
                    })
                    .is_err()
                }
                7..=8 => {
                    if let Ok(mut stream) = a.stream(stream_identifier) {
                        let _ = stream.read();
                    }
                    false
                }
                9 => a
                    .handle_forward_tsn(&ChunkForwardTsn {
                        new_cumulative_tsn: a.peer_last_tsn + below(4) as u32,
                        streams: vec![ChunkForwardTsnStream {
                            identifier: stream_identifier,
                            sequence: below(6) as u16,
                        }],
                    })
                    .is_err(),
                10 => {
                    let reset: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
                        reconfig_request_sequence_number: step,
                        reconfig_response_sequence_number: u32::MAX,
                        sender_last_tsn: tsn + below(3) as u32,
                        stream_identifiers: vec![stream_identifier],
                    });
                    a.handle_reconfig_param(&reset, &mut vec![]).is_err()
                }
                _ => {
                    if let Ok(mut stream) = a.stream(stream_identifier) {
                        let _ = stream.stop();
                    }
                    false
                }
            };

            let held = bytes_in_reassembly_queues(&a);
            assert_eq!(
                a.reassembly_bytes.load(Ordering::Relaxed),
                held,
                "seed {seed} step {step}"
            );
            assert_eq!(
                a.reassembly_chunks.load(Ordering::Relaxed),
                chunks_in_reassembly_queues(&a),
                "seed {seed} step {step}"
            );
            // Not after every step, so that the stream it remembers as
            // readable is often one that has been read or reset since.
            if below(3) == 0 {
                let readable = |s: &StreamState| {
                    matches!(
                        s.state,
                        RecvSendState::Readable | RecvSendState::ReadWritable
                    ) && s.reassembly_queue.is_readable()
                };
                let exhausted = a.get_my_receiver_window_credit() == 0
                    && (held > 0 || !a.deferred_reset_data.is_empty())
                    && a.payload_queue.is_empty()
                    && !a.streams.values().any(readable);
                assert_eq!(
                    a.receive_capacity_exhausted(),
                    exhausted,
                    "seed {seed} step {step}"
                );
            }
            let deferred: usize = a
                .deferred_reset_data
                .values()
                .map(|chunk| chunk.user_data.len())
                .sum();
            assert_eq!(
                a.get_my_receiver_window_credit() as usize,
                256usize.saturating_sub(held + deferred),
                "seed {seed} step {step}"
            );

            // the association does not go on after an error
            if failed || a.state != AssociationState::Established {
                break;
            }
        }

        // Streams that go away give their bytes and their chunks back.
        a.streams.clear();
        assert_eq!(a.reassembly_bytes.load(Ordering::Relaxed), 0, "seed {seed}");
        assert_eq!(
            a.reassembly_chunks.load(Ordering::Relaxed),
            0,
            "seed {seed}"
        );
    }
}

/// The causes of the ERROR chunks in `packets`, as cause code and value.
fn error_causes(packets: &[Packet]) -> Vec<(u16, Vec<u8>)> {
    let chunks = packets.iter().flat_map(|packet| &packet.chunks);
    chunks
        .filter_map(|chunk| chunk.as_any().downcast_ref::<ChunkError>())
        .flat_map(|error| &error.error_causes)
        .map(|cause| (cause.code.0, cause.raw.to_vec()))
        .collect()
}

#[test]
fn test_data_on_stream_outside_the_inbound_range_is_refused() -> Result<()> {
    let mut a = create_association(TransportConfig::default().with_max_num_inbound_streams(4));
    a.state = AssociationState::Established;
    let tsn = a.peer_last_tsn;

    // Stream 3 is the last of the four.
    let reply = a.handle_data(&one_byte_stream_message(tsn + 1, 3, 0))?;
    assert!(error_causes(&reply).is_empty());
    assert!(a.streams.contains_key(&3));
    let credit = a.get_my_receiver_window_credit();
    let events = a.events.len();

    // Stream 4: no stream, no event, nothing held. The TSN is the next one,
    // so the SACK covers it.
    a.handle_chunk_start();
    let reply = a.handle_data(&one_byte_stream_message(tsn + 2, 4, 0))?;
    assert_eq!(error_causes(&reply), [(1, vec![0, 4, 0, 0])]);
    assert_eq!(a.streams.len(), 1);
    assert_eq!(a.stream_queue.len(), 1);
    assert_eq!(a.events.len(), events);
    assert_eq!(a.get_my_receiver_window_credit(), credit);
    assert_eq!(a.peer_last_tsn, tsn + 2);
    // The SACK follows the usual rules, as for any other DATA chunk.
    assert!(a.delayed_ack_triggered && !a.immediate_ack_triggered);

    // Past a gap the chunk leaves no record and gets no ERROR chunk, however
    // many arrive.
    for late in 4..100 {
        a.handle_chunk_start();
        let reply = a.handle_data(&one_byte_stream_message(tsn + late, 0x1234, 0))?;
        assert!(reply.is_empty());
    }
    assert_eq!(a.peer_last_tsn, tsn + 2);
    assert!(a.payload_queue.is_empty());
    assert_eq!(a.streams.len(), 1);

    // Once the gap is closed the peer's retransmission is acknowledged and
    // answered. The chunk asks for a SACK at once and gets it.
    a.handle_chunk_start();
    a.handle_data(&one_byte_stream_message(tsn + 3, 3, 1))?;
    let reply = a.handle_data(&ChunkPayloadData {
        immediate_sack: true,
        ..one_byte_stream_message(tsn + 4, 4, 0)
    })?;
    assert_eq!(error_causes(&reply), [(1, vec![0, 4, 0, 0])]);
    assert_eq!(a.peer_last_tsn, tsn + 4);
    assert!(a.immediate_ack_triggered);

    // One that was acknowledged before gets no ERROR chunk again.
    a.handle_chunk_start();
    let reply = a.handle_data(&one_byte_stream_message(tsn + 2, 4, 0))?;
    assert!(reply.is_empty());
    assert_eq!(a.peer_last_tsn, tsn + 4);
    assert!(a.payload_queue.is_empty());
    Ok(())
}

/// A packet that arrives again and again draws one ERROR chunk, and as many
/// SACKs as any other repeated DATA would.
#[test]
fn test_repeated_data_on_an_invalid_stream_gets_one_error_chunk() -> Result<()> {
    let mut a = create_association(TransportConfig::default().with_max_num_inbound_streams(4));
    a.state = AssociationState::Established;
    a.control_queue.clear(); // the INIT of a new association
    let now = Instant::now();
    while a.poll_transmit(now).is_some() {}

    let repeat = |a: &mut Association, stream_identifier: u16| -> Result<(usize, usize)> {
        let raw = Packet {
            common_header: CommonHeader {
                source_port: 5000,
                destination_port: 5000,
                verification_tag: a.my_verification_tag,
            },
            chunks: vec![Box::new(one_byte_stream_message(
                a.peer_last_tsn + 1,
                stream_identifier,
                0,
            ))],
        }
        .marshal()?;
        let (mut errors, mut datagrams) = (0, 0);
        for _ in 0..20 {
            a.handle_inbound(Packet::unmarshal(&raw)?, now)?;
            while let Some(transmit) = a.poll_transmit(now) {
                let Payload::RawEncode(contents) = transmit.payload else {
                    continue;
                };
                for content in contents {
                    datagrams += 1;
                    let chunks = Packet::unmarshal(&content)?.chunks;
                    let is_error = chunks.iter().filter(|c| c.as_any().is::<ChunkError>());
                    errors += is_error.count();
                }
            }
        }
        Ok((errors, datagrams))
    };

    let (errors, on_valid_stream) = repeat(&mut a, 3)?;
    assert_eq!(errors, 0);
    let (errors, on_invalid_stream) = repeat(&mut a, 4)?;
    assert_eq!(errors, 1);
    assert_eq!(on_invalid_stream, on_valid_stream + 1);
    Ok(())
}

/// A packet full of DATA chunks on invalid streams is answered with one
/// ERROR chunk, and all its TSNs are acknowledged.
#[test]
fn test_one_error_chunk_answers_a_packet_of_data_on_invalid_streams() -> Result<()> {
    let mut a = create_association(TransportConfig::default().with_max_num_inbound_streams(4));
    a.state = AssociationState::Established;
    a.control_queue.clear(); // the INIT of a new association
    let now = Instant::now();
    let mut tsn = a.peer_last_tsn;

    let packet_for_streams = |tsn: &mut u32, streams: core::ops::Range<u16>| {
        let mut packet = Packet {
            common_header: CommonHeader {
                source_port: 5000,
                destination_port: 5000,
                ..Default::default()
            },
            ..Default::default()
        };
        for stream_identifier in streams {
            *tsn += 1;
            let chunk = one_byte_stream_message(*tsn, stream_identifier, 0);
            packet.chunks.push(Box::new(chunk));
        }
        packet
    };

    let packet = packet_for_streams(&mut tsn, 4..64);
    a.handle_inbound(packet, now)?;
    let replies: Vec<Packet> = a.control_queue.drain(..).collect();
    assert_eq!(error_causes(&replies), [(1, vec![0, 4, 0, 0])]);
    assert_eq!(replies.len(), 1);
    assert_eq!(a.peer_last_tsn, tsn);
    assert!(a.streams.is_empty());
    assert_eq!(a.ack_state, AckState::Delay);

    // The next packet is answered again. DATA on a valid stream in it is
    // delivered as usual.
    let packet = packet_for_streams(&mut tsn, 3..6);
    a.handle_inbound(packet, now)?;
    let replies: Vec<Packet> = a.control_queue.drain(..).collect();
    assert_eq!(error_causes(&replies), [(1, vec![0, 4, 0, 0])]);
    assert_eq!(replies.len(), 1);
    assert_eq!(a.peer_last_tsn, tsn);
    assert_eq!(a.streams.len(), 1);
    assert!(a.stream(3)?.read()?.is_some());

    // A chunk that was acknowledged before does not use up the answer. The
    // ERROR chunk names the stream of the new chunk behind it.
    let mut packet = packet_for_streams(&mut tsn, 7..8);
    packet
        .chunks
        .insert(0, Box::new(one_byte_stream_message(tsn - 1, 9, 0)));
    a.handle_inbound(packet, now)?;
    let replies: Vec<Packet> = a.control_queue.drain(..).collect();
    assert_eq!(error_causes(&replies), [(1, vec![0, 7, 0, 0])]);
    assert_eq!(a.peer_last_tsn, tsn);
    Ok(())
}

#[test]
fn test_default_inbound_range_ends_at_stream_65534() -> Result<()> {
    let mut a = create_association(TransportConfig::default());
    a.state = AssociationState::Established;
    let tsn = a.peer_last_tsn;

    let reply = a.handle_data(&one_byte_stream_message(tsn + 1, 65534, 0))?;
    assert!(error_causes(&reply).is_empty());
    assert!(a.streams.contains_key(&65534));

    let reply = a.handle_data(&one_byte_stream_message(tsn + 2, 65535, 0))?;
    assert_eq!(error_causes(&reply), [(1, vec![0xff, 0xff, 0, 0])]);
    assert_eq!(a.streams.len(), 1);
    Ok(())
}

/// Each direction gets as many streams as its sender asks for, up to what its
/// receiver accepts. `local` and `peer` are (outbound, inbound) counts.
#[test]
fn test_stream_counts_pair_a_sender_with_its_receiver() -> Result<()> {
    let now = Instant::now();
    let cases = [
        // local, peer, negotiated local (outbound, inbound)
        ((20, 10), (15, 5), (5, 10)),
        ((20, 10), (3, 30), (20, 3)),
        ((7, 7), (7, 7), (7, 7)),
        ((u16::MAX, u16::MAX), (1024, 2048), (2048, 1024)),
    ];

    for (local, peer, negotiated) in cases {
        let config = || {
            TransportConfig::default()
                .with_max_num_outbound_streams(local.0)
                .with_max_num_inbound_streams(local.1)
        };
        let from_peer = |a: &Association, is_ack: bool| {
            let packet = Packet {
                common_header: CommonHeader {
                    source_port: a.destination_port,
                    destination_port: a.source_port,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut init = ChunkInit {
                is_ack,
                initial_tsn: 1234,
                num_outbound_streams: peer.0,
                num_inbound_streams: peer.1,
                initiate_tag: 5678,
                advertised_receiver_window_credit: 512 * 1024,
                ..Default::default()
            };
            if is_ack {
                init.params = vec![Box::new(ParamStateCookie::new())];
            }
            (packet, init)
        };
        let counts =
            |a: &Association| (a.my_max_num_outbound_streams, a.my_max_num_inbound_streams);

        // The INIT ACK tells the peer the counts in use.
        let mut a = create_association(config());
        let (packet, init) = from_peer(&a, false);
        let reply = a.handle_init(&packet, &init)?;
        assert_eq!(counts(&a), negotiated, "INIT {local:?} {peer:?}");
        let init_ack = reply[0].chunks[0]
            .as_any()
            .downcast_ref::<ChunkInit>()
            .unwrap();
        assert_eq!(
            (init_ack.num_outbound_streams, init_ack.num_inbound_streams),
            negotiated
        );

        let mut a = create_association(config());
        a.set_state(AssociationState::CookieWait);
        let (packet, init_ack) = from_peer(&a, true);
        a.handle_init_ack(&packet, &init_ack, now)?;
        assert_eq!(counts(&a), negotiated, "INIT ACK {local:?} {peer:?}");

        // DATA is checked against the negotiated inbound count.
        a.state = AssociationState::Established;
        let tsn = a.peer_last_tsn;
        let inbound = negotiated.1;
        let reply = a.handle_data(&one_byte_stream_message(tsn + 1, inbound - 1, 0))?;
        assert!(error_causes(&reply).is_empty());
        let reply = a.handle_data(&one_byte_stream_message(tsn + 2, inbound, 0))?;
        assert_eq!(error_causes(&reply).len(), 1);
    }
    Ok(())
}

/// An association whose receive window is full to the byte, and the last
/// TSN the peer used. Every stream holds the first fragment of a message.
/// The stream that a walk over the streams reaches last also holds a whole
/// unordered message, which nobody reads.
fn association_with_a_full_window(streams: u16) -> Result<(Association, u32)> {
    let window = u32::from(streams) + 1;
    let config = TransportConfig::default().with_max_receive_buffer_size(window);
    let mut a = create_association(config);
    a.state = AssociationState::Established;
    let mut tsn = a.peer_last_tsn;
    for id in 0..streams {
        tsn += 1;
        a.handle_data(&ChunkPayloadData {
            ending_fragment: false,
            ..one_byte_stream_message(tsn, id, 0)
        })?;
    }
    let last = *a.streams.keys().last().unwrap();
    tsn += 1;
    a.handle_data(&ChunkPayloadData {
        unordered: true,
        ..one_byte_stream_message(tsn, last, 0)
    })?;
    assert_eq!(a.get_my_receiver_window_credit(), 0);
    Ok((a, tsn))
}

/// DATA that finds the window full is dropped until there is room to receive it.
#[test]
fn test_full_receive_window_tracks_readable_streams() -> Result<()> {
    let (mut a, mut tsn) = association_with_a_full_window(4)?;
    let peer_last_tsn = a.peer_last_tsn;

    for _ in 0..2 {
        tsn += 1;
        a.handle_data(&one_byte_stream_message(tsn, 0, 1))?;
    }

    assert_eq!(a.peer_last_tsn, peer_last_tsn);
    assert_eq!(a.get_my_receiver_window_credit(), 0);

    // The same when the message to read is on another stream every time:
    // the application reads it, the peer fills the window with a message on
    // the other stream and sends a chunk that is dropped.
    let ids: Vec<StreamId> = a.streams.keys().copied().collect();
    for round in 0..4 {
        let readable = a.readable_stream.unwrap();
        assert!(a.stream(readable)?.read()?.is_some());
        a.handle_data(&ChunkPayloadData {
            unordered: true,
            ..one_byte_stream_message(a.peer_last_tsn + 1, ids[ids.len() - 1 - round % 2], 0)
        })?;
        tsn += 1;
        a.handle_data(&one_byte_stream_message(tsn, 0, 1))?;
    }

    // Once that message is read, the next chunk fills the window with data
    // that nothing can complete, and the stream remembered as readable must
    // not hide that.
    let readable = a.readable_stream.unwrap();
    assert!(a.stream(readable)?.read()?.is_some());
    assert_eq!(a.get_my_receiver_window_credit(), 1);
    let in_order = one_byte_stream_message(a.peer_last_tsn + 1, 0, 1);
    assert_eq!(
        a.handle_data(&in_order).err(),
        Some(Error::ErrReceiveBufferExhausted)
    );
    Ok(())
}

/// What a walk has compared with the replay, see below.
#[derive(Debug, Default)]
struct Replayed {
    accepted: usize,
    rejected: usize,
    prunes: usize,
    dropping_prunes: usize,
    /// Checks that had no meaningful replay to compare with.
    skipped: usize,
}

/// The replay is what the association did before `DeferredResetData` kept its
/// reassembly queues. For every DATA chunk and every deferred Forward-TSN it
/// built a reassembly queue from all chunks held for the stream generation.
/// That is slow, and it is the reference here. The walks below ask both and
/// the two must agree.
impl Association {
    /// TSNs wrap around, so comparing two of them only means something while
    /// they are less than half the number space apart. A peer that follows
    /// the rules also never moves a reset boundary backwards. Outside of that
    /// the replay depends on where its comparisons happen to wrap, and is no
    /// reference.
    fn deferred_reset_tsns_are_comparable(
        &self,
        stream_identifier: StreamId,
        tsn: Option<u32>,
    ) -> bool {
        let boundaries = Self::reset_boundaries(
            &self.retiring_streams,
            &self.reconfig_requests,
            stream_identifier,
        );
        let Some(first) = boundaries.first().copied() else {
            return true;
        };
        let offsets: Vec<u32> = boundaries.iter().map(|b| b.wrapping_sub(first)).collect();
        offsets.windows(2).all(|pair| pair[0] <= pair[1])
            && offsets.iter().all(|offset| *offset < 1 << 31)
            && self
                .deferred_reset_data
                .values()
                .filter(|chunk| chunk.stream_identifier == stream_identifier)
                .map(|chunk| chunk.tsn)
                .chain(tsn)
                .all(|tsn| (1..1 << 31).contains(&tsn.wrapping_sub(first)))
    }

    /// The reset boundaries around `tsn`, as the old code looked them up.
    fn replay_deferred_generation_bounds(
        &self,
        stream_identifier: StreamId,
        tsn: u32,
    ) -> Option<(u32, Option<u32>)> {
        let retirement_boundaries = self.retiring_streams.get(&stream_identifier);
        let pending_boundary = self
            .reconfig_requests
            .values()
            .find(|request| Self::reset_request_affects_stream(request, stream_identifier))
            .map(|request| request.sender_last_tsn);

        let mut boundaries: Vec<u32> = retirement_boundaries
            .into_iter()
            .flat_map(|boundaries| boundaries.iter().copied())
            .collect();
        if let Some(pending_boundary) = pending_boundary {
            if boundaries.last().copied() != Some(pending_boundary) {
                boundaries.push(pending_boundary);
            }
        }

        let mut lower = *boundaries.first()?;
        for upper in boundaries.into_iter().skip(1) {
            if sna32lte(tsn, upper) {
                return Some((lower, Some(upper)));
            }
            lower = upper;
        }
        Some((lower, None))
    }

    /// Whether the old code would hold `d`.
    fn replay_deferred_reset_validation(&self, d: &ChunkPayloadData) -> Result<()> {
        let Some((lower, upper)) =
            self.replay_deferred_generation_bounds(d.stream_identifier, d.tsn)
        else {
            return Ok(());
        };

        let mut chunks: Vec<ChunkPayloadData> = self
            .deferred_reset_data
            .values()
            .filter(|chunk| {
                chunk.stream_identifier == d.stream_identifier
                    && sna32gt(chunk.tsn, lower)
                    && upper.is_none_or(|upper| sna32lte(chunk.tsn, upper))
            })
            .cloned()
            .collect();
        chunks.sort_unstable_by_key(|chunk| chunk.tsn.wrapping_sub(lower));

        let mut validation_queue =
            ReassemblyQueue::new(d.stream_identifier, self.max_receive_message_size);
        for chunk in chunks {
            validation_queue.push(chunk)?;
        }
        validation_queue.push(d.clone()).map(|_| ())
    }

    /// The TSNs that the old code would still hold after a prune, across all
    /// streams. None if the held DATA does not fit a reassembly queue, which
    /// leaves nothing to compare with.
    fn replay_deferred_reset_prune(
        &self,
        stream_identifier: StreamId,
        generation_boundary: Option<u32>,
        kind: DeferredForwardTsnKind,
    ) -> Option<FxHashSet<u32>> {
        let held: FxHashSet<u32> = self.deferred_reset_data.keys().copied().collect();
        let mut chunks: Vec<ChunkPayloadData> = self
            .deferred_reset_data
            .values()
            .filter(|chunk| {
                chunk.stream_identifier == stream_identifier
                    && self
                        .replay_deferred_generation_bounds(stream_identifier, chunk.tsn)
                        .is_some_and(|(_, upper)| upper == generation_boundary)
            })
            .cloned()
            .collect();
        if chunks.is_empty() {
            return Some(held);
        }

        chunks.sort_unstable_by_key(|chunk| {
            self.replay_deferred_generation_bounds(stream_identifier, chunk.tsn)
                .map(|(lower, _)| chunk.tsn.wrapping_sub(lower))
                .unwrap_or_default()
        });
        let targeted_tsns: FxHashSet<u32> = chunks.iter().map(|chunk| chunk.tsn).collect();

        let mut queue = ReassemblyQueue::new(stream_identifier, self.max_receive_message_size);
        for chunk in chunks {
            queue.push(chunk).ok()?;
        }
        match kind {
            DeferredForwardTsnKind::Ordered {
                last_ssn,
                new_cumulative_tsn,
            } => {
                queue.forward_tsn_for_ordered_bounded(last_ssn, new_cumulative_tsn);
            }
            DeferredForwardTsnKind::Unordered { new_cumulative_tsn } => {
                queue.forward_tsn_for_unordered(new_cumulative_tsn);
            }
        }

        let retained_tsns: FxHashSet<u32> = queue
            .ordered
            .iter()
            .chain(&queue.unordered)
            .chain(&queue.unordered_chunks)
            .flat_map(|chunks| chunks.chunks.iter())
            .map(|chunk| chunk.tsn)
            .collect();
        Some(
            held.into_iter()
                .filter(|tsn| !targeted_tsns.contains(tsn) || retained_tsns.contains(tsn))
                .collect(),
        )
    }

    /// `handle_data`. If `d` is about to be held, the replay says first
    /// whether it may be, and `handle_data` must refuse it or not accordingly.
    fn handle_data_like_replay(&mut self, d: &ChunkPayloadData, seen: &mut Replayed) {
        // These walks keep enough receive credit to avoid eviction. Only
        // DATA within the range of a SACK gap offset reaches validation.
        assert!(self.get_my_receiver_window_credit() > 0);
        let in_range = d.tsn.wrapping_sub(self.peer_last_tsn) <= u32::from(u16::MAX);
        let held = in_range
            && self.payload_queue.can_push(d, self.peer_last_tsn)
            && self.data_is_above_pending_reset(d);
        if !held {
            let _ = self.handle_data(d);
        } else if !self.deferred_reset_tsns_are_comparable(d.stream_identifier, Some(d.tsn)) {
            seen.skipped += 1;
            let _ = self.handle_data(d);
        } else {
            let replayed = self.replay_deferred_reset_validation(d);
            match replayed {
                Ok(()) => seen.accepted += 1,
                Err(_) => seen.rejected += 1,
            }
            assert_eq!(
                self.handle_data(d).map(|_| ()),
                replayed,
                "deferred DATA tsn={} stream={} must pass or fail like its replay",
                d.tsn,
                d.stream_identifier,
            );
        }
    }

    /// Prune the held DATA the way a deferred Forward-TSN does, and compare
    /// what stays with the replay.
    fn prune_like_replay(
        &mut self,
        stream_identifier: StreamId,
        generation_boundary: Option<u32>,
        kind: DeferredForwardTsnKind,
        seen: &mut Replayed,
    ) {
        let (DeferredForwardTsnKind::Ordered {
            new_cumulative_tsn, ..
        }
        | DeferredForwardTsnKind::Unordered { new_cumulative_tsn }) = kind;
        let comparable =
            self.deferred_reset_tsns_are_comparable(stream_identifier, Some(new_cumulative_tsn));
        let replayed = if comparable {
            self.replay_deferred_reset_prune(stream_identifier, generation_boundary, kind)
        } else {
            seen.skipped += 1;
            None
        };
        let before = self.deferred_reset_data.len();

        self.prune_deferred_reset_data_for_forward_tsn(
            stream_identifier,
            generation_boundary,
            kind,
        );
        held_bytes(self);
        let Some(replayed) = replayed else {
            return;
        };
        seen.prunes += 1;
        seen.dropping_prunes += usize::from(replayed.len() < before);

        let sorted = |tsns: FxHashSet<u32>| {
            let mut tsns: Vec<u32> = tsns.into_iter().collect();
            tsns.sort_unstable();
            tsns
        };
        assert_eq!(
            sorted(self.deferred_reset_data.keys().copied().collect()),
            sorted(replayed),
            "Forward-TSN on stream {stream_identifier} must leave the held DATA that its \
             replay leaves",
        );
    }

    /// Releasing held DATA pushes it into a new reassembly queue while the
    /// application reads. That happens in TSN order when an older generation
    /// is drained and in map order when a reset is performed. So what is held
    /// must fit such a queue in any order.
    fn assert_deferred_reset_data_can_be_released(&self) {
        type Generation = (StreamId, u32, Option<u32>);
        let mut generations: FxHashMap<Generation, Vec<ChunkPayloadData>> = FxHashMap::default();
        for chunk in self.deferred_reset_data.values() {
            let stream = chunk.stream_identifier;
            if !self.deferred_reset_tsns_are_comparable(stream, None) {
                continue;
            }
            if let Some((lower, upper)) = self.replay_deferred_generation_bounds(stream, chunk.tsn)
            {
                generations
                    .entry((stream, lower, upper))
                    .or_default()
                    .push(chunk.clone());
            }
        }

        for ((stream, lower, _), mut chunks) in generations {
            let release = |chunks: &[ChunkPayloadData], order: &str| {
                let mut queue = ReassemblyQueue::new(stream, self.max_receive_message_size);
                for chunk in chunks {
                    assert_eq!(
                        queue.push(chunk.clone()).err(),
                        None,
                        "DATA held for stream {stream} above TSN {lower} must fit a reassembly \
                         queue in {order} order, tsn={}",
                        chunk.tsn,
                    );
                }
            };
            release(&chunks, "map");
            chunks.sort_unstable_by_key(|chunk| chunk.tsn.wrapping_sub(lower));
            release(&chunks, "TSN");
            chunks.reverse();
            release(&chunks, "reverse TSN");
        }
    }
}

/// What the reassembly queue of one held generation holds. Each message is
/// its kind, its SSN, its TSNs and its bytes. None stands for a generation
/// whose chunks do not fit a queue.
type HeldView = (Option<Vec<(&'static str, u16, Vec<u32>, usize)>>, Vec<u32>);

impl DeferredResetData {
    /// The queues by stream and generation, without the empty ones.
    fn view(&self) -> Vec<((StreamId, usize), HeldView)> {
        let mut view = vec![];
        for (stream, held) in &self.queues {
            assert_eq!(held.generations.len(), held.boundaries.len());
            for (i, generation) in held.generations.iter().enumerate() {
                let messages = generation.queue.as_ref().map(|queue| {
                    assert_eq!(queue.next_ssn, 0, "a held queue has skipped no SSN");
                    let kinds = [
                        ("ordered", &queue.ordered),
                        ("unordered", &queue.unordered),
                        ("fragments", &queue.unordered_chunks),
                    ];
                    let mut messages = vec![];
                    let mut n_bytes = 0;
                    for (kind, sets) in kinds {
                        for set in sets {
                            let ssn = if kind == "ordered" { set.ssn } else { 0 };
                            // Which chunk comes first is left open, because TSNs
                            // from all over the number space have no one order.
                            let mut tsns: Vec<u32> = set.chunks.iter().map(|c| c.tsn).collect();
                            tsns.sort_unstable();
                            assert!(!tsns.is_empty());
                            assert_eq!(set.n_bytes, set.len());
                            n_bytes += set.n_bytes;
                            messages.push((kind, ssn, tsns, set.n_bytes));
                        }
                    }
                    assert_eq!(queue.get_num_bytes(), n_bytes);
                    messages.sort_unstable();
                    messages
                });
                let mut unqueued = generation.unqueued.clone();
                unqueued.sort_unstable();
                if messages.as_ref().is_some_and(|m| m.is_empty()) && unqueued.is_empty() {
                    continue;
                }
                view.push(((*stream, i), (messages, unqueued)));
            }
        }
        view.sort_unstable();
        view
    }

    /// What is kept up to date must be what a fresh start gives. `limit` is
    /// the largest message a reassembly queue takes.
    fn assert_consistent(&self, limit: u32) {
        let n_bytes: usize = self.values().map(|d| d.user_data.len()).sum();
        assert_eq!(self.n_bytes, n_bytes);
        if self.stale {
            return;
        }

        // Every held chunk is in the queue of its stream or was left out by
        // it, and the queues hold nothing else.
        let mut queued: Vec<u32> = vec![];
        let mut refused = FxHashSet::default();
        for ((stream, _), (messages, unqueued)) in self.view() {
            queued.extend(unqueued);
            match messages {
                Some(messages) => queued.extend(messages.into_iter().flat_map(|m| m.2)),
                None => drop(refused.insert(stream)),
            }
        }
        queued.sort_unstable();
        let mut held: Vec<u32> = self
            .values()
            .filter(|chunk| {
                let stream = chunk.stream_identifier;
                let queues = self.queues.get(&stream);
                assert!(queues.is_some(), "no queues for {stream}");
                queues.is_some_and(|q| !q.boundaries.is_empty()) && !refused.contains(&stream)
            })
            .map(|chunk| chunk.tsn)
            .collect();
        held.sort_unstable();
        if refused.is_empty() {
            assert_eq!(queued, held);
        }

        let mut fresh = DeferredResetData {
            chunks: self.chunks.clone(),
            stale: true,
            ..Default::default()
        };
        let boundaries_of = |stream| {
            let known = self.queues.get(&stream);
            known.map_or(vec![], |held: &HeldQueues| held.boundaries.clone())
        };
        fresh.settle(0, boundaries_of, limit);
        assert_eq!(self.view(), fresh.view());
    }
}

fn deferred_reset_association() -> Association {
    Association {
        state: AssociationState::Established,
        peer_last_tsn: 0,
        my_next_tsn: 1,
        max_receive_buffer_size: 1024 * 1024,
        max_receive_message_size: 256 * 1024,
        max_payload_size: 1200,
        use_forward_tsn: true,
        ..Default::default()
    }
}

fn request_stream_reset(
    a: &mut Association,
    rsn: u32,
    stream_ids: &[StreamId],
    sender_last_tsn: u32,
) {
    let request: Box<dyn Param + Send + Sync> = Box::new(ParamOutgoingResetRequest {
        reconfig_request_sequence_number: rsn,
        reconfig_response_sequence_number: u32::MAX,
        sender_last_tsn,
        stream_identifiers: stream_ids.to_vec(),
    });
    a.handle_reconfig_param(&request, &mut vec![]).unwrap();
}

/// A stream whose reset was performed while it held one byte of a message that
/// never completes. The application cannot drain it, so every later DATA chunk
/// of the stream stays deferred.
fn association_with_undrained_reset_stream(stream_id: StreamId) -> Association {
    let mut a = deferred_reset_association();
    a.handle_data(&ChunkPayloadData {
        tsn: 1,
        stream_identifier: stream_id,
        beginning_fragment: true,
        user_data: Bytes::from_static(b"x"),
        ..Default::default()
    })
    .unwrap();
    request_stream_reset(&mut a, 7, &[stream_id], 1);
    assert!(a.retiring_streams.contains_key(&stream_id));
    a
}

fn one_byte_fragment(tsn: u32, stream_id: StreamId, ssn: u16) -> ChunkPayloadData {
    ChunkPayloadData {
        tsn,
        stream_identifier: stream_id,
        stream_sequence_number: ssn,
        user_data: Bytes::from_static(b"x"),
        ..Default::default()
    }
}

/// Best of three runs, so that a busy machine does not look like slow code.
fn best_time(mut run: impl FnMut() -> Duration) -> Duration {
    (0..3).map(|_| run()).min().unwrap()
}

/// A stream reset cannot finish because the last TSN from before it never
/// arrives. `n` one-byte fragments of one message arrive after it and are
/// held.
fn time_data_behind_in_progress_reset(n: u32) -> Duration {
    let mut a = deferred_reset_association();
    a.create_stream(1, false, PayloadProtocolIdentifier::Binary)
        .unwrap();
    request_stream_reset(&mut a, 7, &[1], 1);
    assert!(a.reconfig_requests.contains_key(&7));

    let start = Instant::now();
    for i in 0..n {
        let mut fragment = one_byte_fragment(2 + i, 1, 0);
        fragment.beginning_fragment = i == 0;
        a.handle_data(&fragment).unwrap();
    }
    let elapsed = start.elapsed();
    assert_eq!(a.deferred_reset_data.len(), n as usize);
    assert_eq!(a.deferred_reset_data.n_bytes, n as usize);
    elapsed
}

#[test]
fn test_data_behind_in_progress_reset_is_not_replayed_per_chunk() {
    // Holding one more chunk used to rebuild a reassembly queue from all held
    // chunks, so four times the chunks took about sixteen times as long.
    // Linear work takes four times as long. Allow eight times, plus slack for
    // timer noise.
    let n = 1000;
    let base = best_time(|| time_data_behind_in_progress_reset(n));
    let fourfold = best_time(|| time_data_behind_in_progress_reset(4 * n));
    assert!(
        fourfold < 8 * base + Duration::from_millis(50),
        "{n} held DATA chunks took {base:?}, {} took {fourfold:?}",
        4 * n
    );
}

/// `held` one-byte messages are deferred behind an undrained reset generation,
/// every second one without its ending fragment. One FORWARD-TSN chunk then
/// names the stream in 290 entries, which is what fits in a 1200-byte packet.
/// It abandons no TSN that any of the messages lacks.
///
/// Returns how long the FORWARD-TSN takes, and how long it takes to build a
/// reassembly queue from the held chunks once.
fn time_forward_tsn_over_held_data(held: u32) -> (Duration, Duration) {
    let mut a = association_with_undrained_reset_stream(5);
    // TSN 2 stays missing, so the cumulative TSN remains 1.
    for i in 0..held {
        let mut message = one_byte_fragment(3 + i, 5, (i % 0x4000) as u16);
        message.beginning_fragment = true;
        message.ending_fragment = i % 2 == 0;
        a.handle_data(&message).unwrap();
    }

    let streams = (0..290)
        .map(|i| ChunkForwardTsnStream {
            identifier: 5,
            sequence: 0x7000 + (i % 16),
        })
        .collect();
    let start = Instant::now();
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 2,
        streams,
    })
    .unwrap();
    let forward_tsn = start.elapsed();
    assert_eq!(
        a.deferred_reset_data.len(),
        held as usize,
        "messages that lack no abandoned TSN survive a Forward-TSN"
    );

    let start = Instant::now();
    let mut chunks: Vec<ChunkPayloadData> = a.deferred_reset_data.values().cloned().collect();
    chunks.sort_unstable_by_key(|chunk| chunk.tsn);
    let mut queue = ReassemblyQueue::new(5, a.max_receive_message_size);
    for chunk in chunks {
        queue.push(chunk).unwrap();
    }
    (forward_tsn, start.elapsed())
}

#[test]
fn test_forward_tsn_does_not_replay_held_data_per_stream_entry() {
    // Each of the 290 stream entries used to build a reassembly queue from
    // all held chunks. Now an entry goes through the queue that is kept,
    // which takes a fraction of the time it takes to build one.
    let held = 4000;
    let forward_tsn = best_time(|| time_forward_tsn_over_held_data(held).0);
    let queue = best_time(|| time_forward_tsn_over_held_data(held).1);
    assert!(
        forward_tsn < 290 * queue,
        "290 Forward-TSN entries over {held} held DATA chunks took {forward_tsn:?}, and \
         building one reassembly queue from the chunks takes {queue:?}",
    );
}

// Run with --release --ignored --nocapture --test-threads=1.
#[test]
#[ignore = "manual deferred reset measurement"]
fn measure_deferred_reset() {
    let n: u32 = std::env::var("DEFERRED_RESET_N")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(1000);
    for n in [n, 2 * n, 4 * n] {
        let data = time_data_behind_in_progress_reset(n);
        let (forward_tsn, _) = time_forward_tsn_over_held_data(n);
        std::println!("n={n}: {n} DATA chunks {data:?}, 290 Forward-TSN entries {forward_tsn:?}");
    }
}

/// A small deterministic generator for [`walk_deferred_resets`].
struct DeferredResetWalk(u64);

impl DeferredResetWalk {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 32) as u32
    }

    fn below(&mut self, n: u32) -> u32 {
        self.next() % n
    }

    fn chance(&mut self, percent: u32) -> bool {
        self.below(100) < percent
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u32) as usize]
    }
}

/// Feed one association a random mix of what a peer and an application can do
/// around stream resets. The size check of every DATA chunk that gets held is
/// compared with its replay, and so are prunes of the held DATA. After every
/// step the held DATA must be releasable.
///
/// With `well_formed`, the unordered fragments at consecutive TSNs form
/// messages of one to four fragments and no SSN is behind 0. Otherwise every
/// fragment sets its B and E bits at random.
fn walk_deferred_resets(seed: u64, steps: usize, well_formed: bool, seen: &mut Replayed) {
    let mut rng = DeferredResetWalk(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    // Every third walk crosses the wrap of the TSN space.
    let base = if seed % 3 == 0 {
        0u32.wrapping_sub(rng.below(64))
    } else {
        rng.next()
    };
    let mut a = Association {
        state: AssociationState::Established,
        peer_last_tsn: base,
        my_next_tsn: 1,
        max_receive_buffer_size: 1024 * 1024,
        // Small enough that fragments regularly add up to too much.
        max_receive_message_size: 3 + rng.below(8),
        max_payload_size: 1200,
        use_forward_tsn: true,
        ..Default::default()
    };
    let mut rsn = rng.next();
    // Reset boundaries never go backwards.
    let mut last_boundary = 0;

    // The B and E bits of an unordered fragment by its distance from `base`.
    let mut messages = vec![];
    while messages.len() < 12 * steps + 16 {
        let fragments = 1 + rng.below(4);
        messages.extend((0..fragments).map(|i| (i == 0, i == fragments - 1)));
    }
    let ssns: &[u16] = if well_formed {
        &[0, 0, 1, 1, 2, 3]
    } else {
        &[0, 0, 1, 1, 2, 3, 40000]
    };

    for _ in 0..steps {
        let cumulative = a.peer_last_tsn.wrapping_sub(base);
        match rng.below(100) {
            0..=59 => {
                let at = cumulative + 1 + rng.below(10);
                let unordered = rng.chance(45);
                let (beginning_fragment, ending_fragment) = if well_formed && unordered {
                    messages[at as usize]
                } else {
                    (rng.chance(40), rng.chance(40))
                };
                let d = ChunkPayloadData {
                    tsn: base.wrapping_add(at),
                    stream_identifier: if rng.chance(85) { 1 } else { 2 },
                    stream_sequence_number: rng.pick(ssns),
                    unordered,
                    beginning_fragment,
                    ending_fragment,
                    user_data: Bytes::from(vec![0; 1 + rng.below(3) as usize]),
                    ..Default::default()
                };
                a.handle_data_like_replay(&d, seen);
            }
            60..=69 => {
                // The next TSN arrives on a stream that is never reset by name.
                let _ = a.handle_data(&ChunkPayloadData {
                    tsn: base.wrapping_add(cumulative + 1),
                    stream_identifier: 3,
                    unordered: true,
                    beginning_fragment: true,
                    ending_fragment: true,
                    user_data: Bytes::from_static(b"x"),
                    ..Default::default()
                });
            }
            70..=81 => {
                if a.reconfig_requests.is_empty() {
                    last_boundary += rng.below(cumulative + 5 - last_boundary);
                    let stream_ids: &[StreamId] = match rng.below(10) {
                        0 => &[],
                        1 => &[1, 2],
                        2 => &[2],
                        _ => &[1],
                    };
                    request_stream_reset(&mut a, rsn, stream_ids, base.wrapping_add(last_boundary));
                    rsn = rsn.wrapping_add(1);
                }
            }
            82..=84 => {
                // What a Forward-TSN does to the held DATA when it concerns
                // a generation that does not exist yet.
                let stream = rng.pick(&[1, 1, 2]);
                if a.forward_tsn_applies_to_current_generation(stream) {
                    continue;
                }
                let new_cumulative_tsn = base.wrapping_add(cumulative + 1 + rng.below(4));
                let kind = if rng.chance(70) {
                    DeferredForwardTsnKind::Ordered {
                        last_ssn: rng.pick(&[0, 1, 2, 3, 0x7fff, 0x8000, 40000, u16::MAX]),
                        new_cumulative_tsn,
                    }
                } else {
                    DeferredForwardTsnKind::Unordered { new_cumulative_tsn }
                };
                let boundary = a.pending_reset_boundary(stream);
                a.prune_like_replay(stream, boundary, kind, seen);
            }
            85..=89 => {
                let new_cumulative_tsn = base.wrapping_add(cumulative + 1 + rng.below(4));
                let entries: Vec<(StreamId, u16)> = (0..rng.below(3))
                    .map(|_| {
                        (
                            rng.pick(&[1, 1, 2]),
                            rng.pick(&[0, 1, 2, 3, 0x7fff, 0x8000, 40000, u16::MAX]),
                        )
                    })
                    .collect();
                if rng.chance(30) {
                    let _ = a.handle_i_forward_tsn(&ChunkIForwardTsn {
                        new_cumulative_tsn,
                        streams: entries
                            .iter()
                            .map(|(identifier, mid)| ChunkIForwardTsnStream {
                                identifier: *identifier,
                                unordered: rng.chance(30),
                                mid: u32::from(*mid),
                            })
                            .collect(),
                    });
                } else {
                    let _ = a.handle_forward_tsn(&ChunkForwardTsn {
                        new_cumulative_tsn,
                        streams: entries
                            .iter()
                            .map(|(identifier, sequence)| ChunkForwardTsnStream {
                                identifier: *identifier,
                                sequence: *sequence,
                            })
                            .collect(),
                    });
                }
            }
            90..=97 => {
                if let Ok(mut stream) = a.stream(rng.pick(&[1, 1, 2, 3])) {
                    // A read can release held DATA, which must not be refused.
                    let read = stream.read();
                    assert!(
                        !matches!(read, Err(Error::ErrInboundPacketTooLarge)),
                        "seed {seed}: a read was refused held DATA"
                    );
                }
            }
            98 => {
                if let Ok(mut stream) = a.stream(rng.pick(&[1, 2])) {
                    let _ = stream.stop();
                }
            }
            _ => while a.poll().is_some() {},
        }

        held_bytes(&a);
        a.assert_deferred_reset_data_can_be_released();
        if a.is_closed() {
            break;
        }
    }
}

#[test]
fn test_deferred_reset_checks_match_reassembly_queue_replay() {
    let mut seen = Replayed::default();
    for seed in 0..100 {
        walk_deferred_resets(seed, 300, true, &mut seen);
    }

    // The walks must have reached what they are meant to compare.
    assert!(seen.accepted > 5000, "{seen:?}");
    assert!(seen.rejected > 200, "{seen:?}");
    assert!(seen.prunes > 500, "{seen:?}");
    assert!(seen.dropping_prunes > 100, "{seen:?}");
    assert_eq!(seen.skipped, 0, "{seen:?}");
}

#[test]
fn test_malformed_deferred_reset_data_stays_releasable() {
    let mut seen = Replayed::default();
    for seed in 0..100 {
        walk_deferred_resets(seed, 300, false, &mut seen);
    }

    assert!(seen.accepted > 5000, "{seen:?}");
    assert!(seen.rejected > 200, "{seen:?}");
    assert!(seen.dropping_prunes > 100, "{seen:?}");
    assert_eq!(seen.skipped, 0, "{seen:?}");
}

/// Like [`walk_deferred_resets`], with a peer that ignores the rules. Its
/// reset boundaries go backwards or lie far from the cumulative TSN, its TSNs
/// are spread over the whole sequence space, and its Forward-TSNs jump across
/// half of it.
fn walk_hostile_deferred_resets(seed: u64, steps: usize, seen: &mut Replayed) {
    let mut rng = DeferredResetWalk(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut a = Association {
        state: AssociationState::Established,
        peer_last_tsn: rng.next(),
        my_next_tsn: 1,
        max_receive_buffer_size: 1024 * 1024,
        max_receive_message_size: 3 + rng.below(8),
        max_payload_size: 1200,
        use_forward_tsn: true,
        ..Default::default()
    };
    let mut rsn = rng.next();
    let far = |rng: &mut DeferredResetWalk| match rng.below(6) {
        0 => rng.next(),
        1 => (1 << 31) - rng.below(4),
        2 => (1 << 30) + rng.below(4),
        3 => 0u32.wrapping_sub(rng.below(8)),
        _ => rng.below(12),
    };

    for _ in 0..steps {
        let cumulative = a.peer_last_tsn;
        match rng.below(100) {
            0..=54 => {
                let d = ChunkPayloadData {
                    tsn: cumulative.wrapping_add(far(&mut rng)),
                    stream_identifier: if rng.chance(85) { 1 } else { 2 },
                    stream_sequence_number: rng.pick(&[0, 0, 1, 1, 2, 3, 40000]),
                    unordered: rng.chance(45),
                    beginning_fragment: rng.chance(40),
                    ending_fragment: rng.chance(40),
                    user_data: Bytes::from(vec![0; 1 + rng.below(3) as usize]),
                    ..Default::default()
                };
                a.handle_data_like_replay(&d, seen);
            }
            55..=64 => {
                let _ = a.handle_data(&ChunkPayloadData {
                    tsn: cumulative.wrapping_add(1),
                    stream_identifier: 3,
                    unordered: true,
                    beginning_fragment: true,
                    ending_fragment: true,
                    user_data: Bytes::from_static(b"x"),
                    ..Default::default()
                });
            }
            65..=79 => {
                if a.reconfig_requests.is_empty() {
                    let stream_ids: &[StreamId] = match rng.below(10) {
                        0 => &[],
                        1 => &[1, 2],
                        2 => &[2],
                        _ => &[1],
                    };
                    let boundary = cumulative.wrapping_add(far(&mut rng));
                    request_stream_reset(&mut a, rsn, stream_ids, boundary);
                    rsn = rsn.wrapping_add(1);
                }
            }
            80..=83 => {
                let stream = rng.pick(&[1, 1, 2]);
                let new_cumulative_tsn = cumulative.wrapping_add(far(&mut rng));
                let kind = if rng.chance(70) {
                    DeferredForwardTsnKind::Ordered {
                        last_ssn: rng.pick(&[0, 1, 2, 3, 0x7fff, 0x8000, 40000, u16::MAX]),
                        new_cumulative_tsn,
                    }
                } else {
                    DeferredForwardTsnKind::Unordered { new_cumulative_tsn }
                };
                let boundary = a.pending_reset_boundary(stream);
                a.prune_like_replay(stream, boundary, kind, seen);
            }
            84..=89 => {
                let _ = a.handle_forward_tsn(&ChunkForwardTsn {
                    new_cumulative_tsn: cumulative.wrapping_add(far(&mut rng)),
                    streams: (0..rng.below(3))
                        .map(|_| ChunkForwardTsnStream {
                            identifier: rng.pick(&[1, 1, 2]),
                            sequence: rng.pick(&[0, 1, 2, 3, 0x7fff, 0x8000, 40000, u16::MAX]),
                        })
                        .collect(),
                });
            }
            90..=97 => {
                if let Ok(mut stream) = a.stream(rng.pick(&[1, 1, 2, 3])) {
                    let _ = stream.read();
                }
            }
            98 => {
                if let Ok(mut stream) = a.stream(rng.pick(&[1, 2])) {
                    let _ = stream.stop();
                }
            }
            _ => while a.poll().is_some() {},
        }

        held_bytes(&a);
        if a.is_closed() {
            break;
        }
    }
}

#[test]
fn test_deferred_reset_bookkeeping_survives_hostile_tsns() {
    let mut seen = Replayed::default();
    for seed in 0..100 {
        walk_hostile_deferred_resets(seed, 300, &mut seen);
    }
    // Most of what such a peer sends has no replay to compare with.
    assert!(seen.accepted + seen.rejected > 500, "{seen:?}");
    assert!(seen.skipped > 500, "{seen:?}");
}

/// The bytes held, after checking that the running total and the reassembly
/// queues of the held DATA are what a fresh start gives.
fn held_bytes(a: &Association) -> usize {
    a.deferred_reset_data
        .assert_consistent(a.max_receive_message_size);
    a.deferred_reset_data.n_bytes
}

#[test]
fn deferred_queue_tracks_eviction_and_retransmission() -> Result<()> {
    let mut a = receive_capacity_gap_association();
    a.max_receive_buffer_size = 2 * GAP_CHUNK as u32;
    request_stream_reset(&mut a, 7, &[1], 10);
    for tsn in [11, 12] {
        receive_capacity_datagram(&mut a, receive_capacity_fragment(tsn, tsn == 11, false))?;
    }
    assert_eq!(held_bytes(&a), 2 * GAP_CHUNK);
    assert_eq!(a.get_my_receiver_window_credit(), 0);

    // Filling the first gap evicts TSN 12 while the reset remains pending.
    let mut first = receive_capacity_fragment(1, true, true);
    first.stream_identifier = 2;
    receive_capacity_datagram(&mut a, first)?;
    assert!(!a.deferred_reset_data.contains_key(&12));
    assert_eq!(held_bytes(&a), GAP_CHUNK);
    assert!(a.stream(2)?.read()?.is_some());
    assert_eq!(a.get_my_receiver_window_credit(), GAP_CHUNK as u32);

    receive_capacity_datagram(&mut a, receive_capacity_fragment(12, false, false))?;
    assert_eq!(held_bytes(&a), 2 * GAP_CHUNK);
    assert_eq!(a.get_my_receiver_window_credit(), 0);
    Ok(())
}

#[test]
fn test_held_byte_count_follows_prune_release_and_discard() -> Result<()> {
    // Stream 1 was reset at TSN 1 and still holds the unread message "old".
    let mut a = association_with_retiring_boundary_data()?;
    let credit = a.get_my_receiver_window_credit();
    let fragment = |tsn, ssn, first, last, data: &'static [u8]| ChunkPayloadData {
        tsn,
        stream_identifier: 1,
        stream_sequence_number: ssn,
        beginning_fragment: first,
        ending_fragment: last,
        user_data: Bytes::from_static(data),
        ..Default::default()
    };

    // TSN 2 stays missing. A complete message, the start of a message whose
    // next TSN 5 never arrives, an unordered fragment, and the end of a
    // message whose previous TSN 7 never arrives.
    a.handle_data(&fragment(3, 0, true, true, b"abc"))?;
    a.handle_data(&fragment(4, 1, true, false, b"de"))?;
    a.handle_data(&ChunkPayloadData {
        unordered: true,
        ..fragment(6, 0, true, false, b"fgh")
    })?;
    a.handle_data(&fragment(8, 2, false, true, b"i"))?;
    assert_eq!(held_bytes(&a), 9);
    assert!(
        a.get_my_receiver_window_credit() < credit,
        "held DATA counts against the receive window"
    );

    // Nothing held lacks a TSN at or before 2.
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 2,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 5,
        }],
    })?;
    assert_eq!(a.peer_last_tsn, 4);
    assert_eq!(held_bytes(&a), 9);

    // TSN 5 is abandoned, so the ordered message that lacks it goes.
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 5,
        streams: vec![ChunkForwardTsnStream {
            identifier: 1,
            sequence: 1,
        }],
    })?;
    assert_eq!(a.peer_last_tsn, 6);
    assert_eq!(held_bytes(&a), 7);
    assert!(a.deferred_reset_data.get(&4).is_none());

    // TSN 7 is abandoned, so the unordered fragment before it goes. The
    // ordered message that lacks TSN 7 is not named by this Forward-TSN and
    // stays.
    a.handle_forward_tsn(&ChunkForwardTsn {
        new_cumulative_tsn: 7,
        streams: vec![],
    })?;
    assert_eq!(a.peer_last_tsn, 8);
    assert_eq!(held_bytes(&a), 4);
    assert!(a.deferred_reset_data.get(&6).is_none());

    // A second reset at TSN 8 ends the generation that holds TSN 3 and 8.
    // TSN 9 belongs to the generation after it.
    request_stream_reset(&mut a, 8, &[1], 8);
    a.handle_data(&fragment(9, 0, true, true, b"jk"))?;
    assert_eq!(held_bytes(&a), 6);

    // Reading "old" drains the first generation and releases the second.
    let old = a.stream(1)?.read()?.unwrap();
    assert_eq!(old.len(), 3);
    assert_eq!(held_bytes(&a), 2);
    assert!(a.deferred_reset_data.get(&9).is_some());
    let stream_bytes = a.streams[&1].get_num_bytes_in_reassembly_queue();
    assert_eq!(stream_bytes, 4, "TSN 3 and 8 moved to the stream");

    // Stopping the stream discards what is still held for it.
    a.stream(1)?.stop()?;
    assert_eq!(held_bytes(&a), 0);
    assert!(a.deferred_reset_data.is_empty());
    Ok(())
}

#[test]
fn test_held_byte_count_follows_reset_completion_and_close() -> Result<()> {
    let mut a = deferred_reset_association();
    a.create_stream(2, false, PayloadProtocolIdentifier::Binary)
        .unwrap();
    let message = |tsn, stream_identifier, data: &'static [u8]| ChunkPayloadData {
        tsn,
        stream_identifier,
        beginning_fragment: true,
        ending_fragment: true,
        user_data: Bytes::from_static(data),
        ..Default::default()
    };

    // The reset of stream 2 cannot finish before TSN 1 and 2 arrive. TSN 3
    // and 4 are held meanwhile.
    request_stream_reset(&mut a, 7, &[2], 2);
    a.handle_data(&message(3, 2, b"new"))?;
    a.handle_data(&message(4, 2, b"newer"))?;
    assert_eq!(held_bytes(&a), 8);

    // Once the cumulative TSN reaches the boundary, the held DATA moves on
    // to the stream.
    a.handle_data(&message(1, 3, b"a"))?;
    assert_eq!(held_bytes(&a), 8);
    a.handle_data(&message(2, 3, b"b"))?;
    assert!(a.reconfig_requests.is_empty());
    assert_eq!(held_bytes(&a), 0);
    assert!(a.deferred_reset_data.is_empty());
    assert_eq!(a.streams[&2].get_num_bytes_in_reassembly_queue(), 8);

    // Closing the association drops whatever is held.
    request_stream_reset(&mut a, 8, &[3], 9);
    a.handle_data(&message(11, 3, b"held"))?;
    assert_eq!(held_bytes(&a), 4);
    a.close()?;
    assert_eq!(held_bytes(&a), 0);
    assert!(a.deferred_reset_data.is_empty());
    Ok(())
}

#[test]
fn test_reset_boundary_inside_held_data_ends_its_generation() -> Result<()> {
    let mut a = association_with_retiring_boundary_data()?;
    a.max_receive_message_size = 5;
    let fragment = |tsn, first, last| ChunkPayloadData {
        tsn,
        stream_identifier: 1,
        unordered: true,
        beginning_fragment: first,
        ending_fragment: last,
        user_data: Bytes::from_static(b"xy"),
        ..Default::default()
    };

    // Two fragments of one message are held. A third would exceed five bytes.
    a.handle_data(&fragment(3, true, false))?;
    a.handle_data(&fragment(4, false, false))?;
    a.handle_data(&ChunkPayloadData {
        tsn: 2,
        stream_identifier: 3,
        unordered: true,
        ..fragment(2, true, true)
    })?;
    assert_eq!(a.peer_last_tsn, 4);

    // The peer resets the stream again, with TSN 3 as the last one it had
    // assigned. TSN 4 and what follows are DATA of the next generation and
    // no longer add to TSN 3.
    request_stream_reset(&mut a, 8, &[1], 3);
    a.handle_data(&fragment(5, false, false))?;
    assert_eq!(held_bytes(&a), 6);
    assert_eq!(
        a.handle_data(&fragment(6, false, true)).unwrap_err(),
        Error::ErrInboundPacketTooLarge,
    );
    assert_eq!(held_bytes(&a), 6);
    Ok(())
}

#[test]
fn test_reset_of_all_streams_refills_held_queues_in_one_pass() {
    let mut held = DeferredResetData::default();
    for stream in 1..=3 {
        let d = one_byte_fragment(10 + u32::from(stream), stream, 0);
        held.hold(&d, |_| vec![10], 4).unwrap();
    }

    // One request resets every stream again, at TSN 20. The next chunk finds
    // the boundaries of its stream changed. That pass over the held chunks
    // brings every stream up to date, so that the other streams do not each
    // make a pass of their own.
    let d = one_byte_fragment(21, 1, 0);
    held.hold(&d, |_| vec![10, 20], 4).unwrap();
    for stream in 1..=3 {
        assert_eq!(held.queues[&stream].boundaries, [10, 20]);
    }
    held.assert_consistent(4);
}

#[test]
fn test_held_queues_follow_what_is_held() {
    // One generation above reset boundary 10, and messages of seven bytes.
    let mut held = DeferredResetData::default();
    let fragment = |tsn, first, last| ChunkPayloadData {
        tsn,
        stream_identifier: 1,
        unordered: true,
        beginning_fragment: first,
        ending_fragment: last,
        user_data: Bytes::from_static(b"xy"),
        ..Default::default()
    };
    let hold = |held: &mut DeferredResetData, d: ChunkPayloadData| {
        let before = (held.len(), held.n_bytes);
        let result = held.hold(&d, |_| vec![10], 7);
        held.assert_consistent(7);
        if result.is_err() {
            assert_eq!(
                (held.len(), held.n_bytes),
                before,
                "a refused chunk is not held"
            );
        }
        result
    };
    let too_large = Err(Error::ErrInboundPacketTooLarge);

    // Three fragments with consecutive TSNs are one message of six bytes,
    // in whatever order they arrive. A fourth is too much.
    for tsn in [11, 13, 12] {
        assert_eq!(hold(&mut held, fragment(tsn, false, false)), Ok(()));
    }
    assert_eq!(hold(&mut held, fragment(14, false, false)), too_large);

    // Without TSN 12, TSN 14 only adds to TSN 13. The queues are filled
    // again once, for the first chunk that comes after TSN 12 has left.
    assert_eq!(held.remove(&12).map(|d| d.tsn), Some(12));
    assert_eq!(held.n_bytes, 4);
    assert!(held.stale);
    assert_eq!(hold(&mut held, fragment(14, false, false)), Ok(()));
    assert!(!held.stale);
    assert_eq!(hold(&mut held, fragment(15, false, true)), Ok(()));
    assert_eq!(hold(&mut held, fragment(12, false, false)), too_large);

    // A fragment that begins a message does not add to one that has ended.
    for tsn in [16, 17, 18] {
        assert_eq!(hold(&mut held, fragment(tsn, tsn == 16, false)), Ok(()));
    }
    assert_eq!(hold(&mut held, fragment(19, false, false)), too_large);

    // An ordered fragment adds to its SSN wherever its TSN lies.
    let ordered = |tsn, ssn| ChunkPayloadData {
        unordered: false,
        stream_sequence_number: ssn,
        ..fragment(tsn, false, false)
    };
    for tsn in [30, 50, 40] {
        assert_eq!(hold(&mut held, ordered(tsn, 4)), Ok(()));
    }
    assert_eq!(hold(&mut held, ordered(32, 4)), too_large);
    assert_eq!(hold(&mut held, ordered(32, 5)), Ok(()));

    // A new stream starts at SSN 0 and its queue ignores an SSN behind that.
    // Such chunks add to nothing, and the first Forward-TSN for their
    // generation drops them.
    for tsn in 60..64 {
        assert_eq!(hold(&mut held, ordered(tsn, 0x8001)), Ok(()));
    }
    assert_eq!(held.queues[&1].generations[0].unqueued, [60, 61, 62, 63]);
    let (held_before, kind) = (
        held.len(),
        DeferredForwardTsnKind::Unordered {
            new_cumulative_tsn: 10,
        },
    );
    held.forward(1, None, kind, |_| vec![10], 7);
    held.assert_consistent(7);
    assert_eq!(held.len(), held_before - 4);
    assert!((60..64).all(|tsn| !held.contains_key(&tsn)));

    for tsn in [11, 13, 14, 15, 16, 17, 18, 30, 40, 50, 32] {
        assert!(held.remove(&tsn).is_some());
        held.assert_consistent(7);
    }
    assert!(held.is_empty());
    assert_eq!(held.n_bytes, 0);
}

#[test]
fn test_held_generations_that_merge_into_too_much_take_no_more() {
    let mut held = DeferredResetData::default();
    let fragment = |tsn| ChunkPayloadData {
        user_data: Bytes::from_static(b"xy"),
        ..one_byte_fragment(tsn, 1, 0)
    };
    let two_generations = |_| vec![10, 20];
    let one_generation = |_| vec![10];

    // Message 0 of the generation up to TSN 20 and message 0 of the one
    // after it have four bytes each, and five are allowed.
    for tsn in [11, 12, 21, 22] {
        held.hold(&fragment(tsn), two_generations, 5).unwrap();
    }
    held.assert_consistent(5);

    // Without the boundary at TSN 20 the four chunks are one message of
    // eight bytes, which no reassembly queue takes. Nothing more is held for
    // that generation, and a Forward-TSN leaves it alone.
    assert_eq!(
        held.hold(&one_byte_fragment(23, 1, 7), one_generation, 5),
        Err(Error::ErrInboundPacketTooLarge),
    );
    assert!(held.queues[&1].generations[0].queue.is_none());
    let kind = DeferredForwardTsnKind::Ordered {
        last_ssn: 0,
        new_cumulative_tsn: 30,
    };
    held.forward(1, None, kind, one_generation, 5);
    held.assert_consistent(5);
    assert_eq!((held.len(), held.n_bytes), (4, 8));

    // With the boundary back, the generations fit again.
    held.hold(&one_byte_fragment(23, 1, 7), two_generations, 5)
        .unwrap();
    held.assert_consistent(5);
    assert_eq!((held.len(), held.n_bytes), (5, 9));
}

#[test]
fn test_sack_reports_the_lowest_gaps_that_fit_in_one_packet() -> Result<()> {
    let mut a = quiet_receiver();
    let capacity = (a.mtu as usize - 12 - 16) / 4;

    // Every second TSN is lost, for more gaps than one packet can report.
    for block in 1..=capacity as u32 + 10 {
        receive_capacity_datagram(&mut a, one_byte_fragment(2 * block, 1, 0))?;
    }
    // Gap Ack Blocks leave no room for a duplicate report.
    assert!(!a.payload_queue.push(one_byte_fragment(2, 1, 0), 0));

    let packets = a.gather_outbound(Instant::now()).0;
    assert_eq!(packets.len(), 1);
    assert!(packets[0].len() <= a.mtu as usize);
    let packet = Packet::unmarshal(&packets[0])?;
    let sack = packet.chunks[0]
        .as_any()
        .downcast_ref::<ChunkSelectiveAck>()
        .unwrap();
    assert_eq!(sack.gap_ack_blocks.len(), capacity);
    assert_eq!(sack.gap_ack_blocks[0].start, 2);
    assert_eq!(sack.gap_ack_blocks[capacity - 1].end, 2 * capacity as u16);
    assert!(sack.duplicate_tsn.is_empty());
    Ok(())
}

/// An established association that has nothing to send.
fn quiet_receiver() -> Association {
    let mut a = create_association(TransportConfig::default());
    a.set_state(AssociationState::Established);
    a.peer_last_tsn = 0;
    a.control_queue.clear(); // the INIT
    a
}

/// The first chunk in flight needs no retransmission here: a Gap Ack Block reports it. The
/// second one has to leave as the zero window probe then, or nothing ever leaves again.
#[test]
fn test_t3_probes_a_closed_window_behind_an_acknowledged_chunk() -> Result<()> {
    let now = Instant::now();
    let mut a = association_with_inflight_data(9, now);
    a.max_payload_size = 1200;
    a.timers.start(Timer::T3RTX, now, 1000);
    let sack = ChunkSelectiveAck {
        cumulative_tsn_ack: 9,
        advertised_receiver_window_credit: 0,
        gap_ack_blocks: vec![crate::chunk::chunk_selective_ack::GapAckBlock { start: 1, end: 1 }],
        duplicate_tsn: vec![],
    };
    a.handle_sack(&sack, now)?;

    for _ in 0..3 {
        let t3 = a.timers.get(Timer::T3RTX).expect("T3-rtx");
        a.handle_timeout(t3);
        let packets = a.get_data_packets_to_retransmit(t3);
        assert_eq!(packets.len(), 1);
        assert_retransmitted_packet(&packets[0], &[11]);
        assert!(a.get_data_packets_to_retransmit(t3).is_empty());
    }
    Ok(())
}

/// All DATA in flight arrived, though the cumulative TSN stays behind. There is nothing to
/// send again, so new DATA has to leave as the zero window probe.
#[test]
fn test_new_data_probes_a_closed_window_when_nothing_is_outstanding() -> Result<()> {
    let now = Instant::now();
    let mut a = association_with_inflight_data(9, now);
    a.max_payload_size = 1200;
    a.max_send_message_size = 1200;
    a.cwnd = 14_000;
    a.create_stream(1, false, PayloadProtocolIdentifier::Binary);
    for _ in 0..2 {
        a.stream(1)?.write(b"payload")?;
    }
    let mut sack = ChunkSelectiveAck {
        cumulative_tsn_ack: 9,
        advertised_receiver_window_credit: 0,
        gap_ack_blocks: vec![crate::chunk::chunk_selective_ack::GapAckBlock { start: 1, end: 3 }],
        duplicate_tsn: vec![],
    };

    // One probe at a time.
    for (tsn, last_received) in [(13, 3), (14, 4)] {
        sack.gap_ack_blocks[0].end = last_received;
        a.handle_sack(&sack, now)?;
        let packets = a.gather_outbound(now).0;
        assert_eq!(packets.len(), 1);
        assert_retransmitted_packet(&Packet::unmarshal(&packets[0])?, &[tsn]);
        assert!(a.gather_outbound(now).0.is_empty());
    }
    Ok(())
}
