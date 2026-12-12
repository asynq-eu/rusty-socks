use std::collections::VecDeque;
use std::sync::Mutex;
use tokio::sync::Notify;
use warp::ws::Message;

use crate::config::{OutboundConfig, OverflowPolicy};

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Delivery {
    Required,
    RoomMessage,
}

pub(crate) struct Outbound {
    config: OutboundConfig,
    messages: Mutex<Option<VecDeque<(Message, Delivery)>>>,
    ready: Notify,
    overflow: Notify,
}

impl Outbound {
    pub(crate) fn new(config: OutboundConfig) -> Self {
        Self {
            config,
            messages: Mutex::new(Some(VecDeque::new())),
            ready: Notify::new(),
            overflow: Notify::new(),
        }
    }

    pub(crate) fn send(&self, message: Message, delivery: Delivery) -> bool {
        let mut state = self
            .messages
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(queue) = state.as_mut() else {
            return false;
        };

        if queue.len() == self.config.capacity.get() {
            let oldest = match self.config.overflow {
                OverflowPolicy::Close => None,
                OverflowPolicy::DropOldest => queue
                    .iter()
                    .position(|(_, kind)| *kind == Delivery::RoomMessage),
            };
            if let Some(index) = oldest {
                queue.remove(index);
            } else if delivery == Delivery::RoomMessage
                && self.config.overflow == OverflowPolicy::DropOldest
            {
                return false;
            } else {
                *state = None;
                self.overflow.notify_one();
                return false;
            }
        }

        queue.push_back((message, delivery));
        self.ready.notify_one();
        true
    }

    pub(crate) async fn recv(&self) -> Message {
        loop {
            let next = self
                .messages
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_mut()
                .and_then(VecDeque::pop_front);
            if let Some((message, _)) = next {
                return message;
            }
            self.ready.notified().await;
        }
    }

    pub(crate) async fn overflowed(&self) {
        self.overflow.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_room_messages_can_be_evicted() {
        let queue = Outbound::new(OutboundConfig {
            capacity: 2usize.try_into().unwrap(),
            overflow: OverflowPolicy::DropOldest,
        });
        assert!(queue.send(Message::text("required"), Delivery::Required));
        for n in 0..1000 {
            assert!(queue.send(Message::text(n.to_string()), Delivery::RoomMessage));
        }
        assert_eq!(queue.recv().await.to_str().unwrap(), "required");
        assert_eq!(queue.recv().await.to_str().unwrap(), "999");

        for _ in 0..2 {
            assert!(queue.send(Message::text("required"), Delivery::Required));
        }
        assert!(!queue.send(Message::text("room"), Delivery::RoomMessage));
        assert!(!queue.send(Message::text("required"), Delivery::Required));
        queue.overflowed().await;
    }
}
