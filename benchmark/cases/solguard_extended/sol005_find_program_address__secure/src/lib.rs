use anchor_lang::prelude::*;

declare_id!("SoLGuardBench005B1111111111111111111111111");

#[program]
pub mod canonical_pda_secure {
    use super::*;

    pub fn verify_escrow_pda(ctx: Context<VerifyEscrow>) -> Result<()> {
        let (expected, _canonical_bump) = Pubkey::find_program_address(
            &[b"escrow", ctx.accounts.owner.key.as_ref()],
            ctx.program_id,
        );
        require_keys_eq!(expected, ctx.accounts.escrow.key());
        Ok(())
    }
}

#[derive(Accounts)]
pub struct VerifyEscrow<'info> {
    pub owner: Signer<'info>,
    pub escrow: Account<'info, EscrowPda>,
}

#[account]
pub struct EscrowPda {
    pub owner: Pubkey,
}
