use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use tokio::sync::mpsc::{channel, Sender};
use tokio::sync::oneshot;

pub type BlockStoreError = Infallible;
type BlockStoreResult<T> = Result<T, BlockStoreError>;

type Key = Vec<u8>;
type Value = Vec<u8>;

enum BlockStoreCommand {
    Write(Key, Value),
    Read(Key, oneshot::Sender<BlockStoreResult<Option<Value>>>),
    NotifyRead(Key, oneshot::Sender<BlockStoreResult<Value>>),
}

#[derive(Clone)]
pub struct BlockStore {
    channel: Sender<BlockStoreCommand>,
}

impl BlockStore {
    pub fn new() -> Self {
        let mut obligations = HashMap::<_, VecDeque<oneshot::Sender<_>>>::new();
        let mut entries = HashMap::<Key, Value>::new();
        let (tx, mut rx) = channel(100);

        tokio::spawn(async move {
            while let Some(command) = rx.recv().await {
                match command {
                    BlockStoreCommand::Write(key, value) => {
                        entries.insert(key.clone(), value.clone());
                        if let Some(mut senders) = obligations.remove(&key) {
                            while let Some(sender) = senders.pop_front() {
                                let _ = sender.send(Ok(value.clone()));
                            }
                        }
                    }
                    BlockStoreCommand::Read(key, sender) => {
                        let _ = sender.send(Ok(entries.get(&key).cloned()));
                    }
                    BlockStoreCommand::NotifyRead(key, sender) => {
                        match entries.get(&key).cloned() {
                            Some(value) => {
                                let _ = sender.send(Ok(value));
                            }
                            None => obligations
                                .entry(key)
                                .or_insert_with(VecDeque::new)
                                .push_back(sender),
                        }
                    }
                }
            }
        });

        Self { channel: tx }
    }

    pub async fn write(&mut self, key: Key, value: Value) {
        if let Err(e) = self
            .channel
            .send(BlockStoreCommand::Write(key, value))
            .await
        {
            panic!("Failed to send Write command to block store: {}", e);
        }
    }

    pub async fn read(&mut self, key: Key) -> BlockStoreResult<Option<Value>> {
        let (sender, receiver) = oneshot::channel();
        if let Err(e) = self
            .channel
            .send(BlockStoreCommand::Read(key, sender))
            .await
        {
            panic!("Failed to send Read command to block store: {}", e);
        }
        receiver
            .await
            .expect("Failed to receive reply to Read command from block store")
    }

    pub async fn notify_read(&mut self, key: Key) -> BlockStoreResult<Value> {
        let (sender, receiver) = oneshot::channel();
        if let Err(e) = self
            .channel
            .send(BlockStoreCommand::NotifyRead(key, sender))
            .await
        {
            panic!("Failed to send NotifyRead command to block store: {}", e);
        }
        receiver
            .await
            .expect("Failed to receive reply to NotifyRead command from block store")
    }
}
